const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use((req, res, next) => {
  const origin = req.headers.origin || "";
  if (/^https:\/\/lab-management-app-hf73\.onrender\.com$/.test(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const required = ["DATABASE_URL", "JWT_SECRET", "ADMIN_USERNAME", "ADMIN_PASSWORD"];
for (const key of required) {
  if (!process.env[key]) {
    console.error("Missing required environment variable:", key);
    process.exit(1);
  }
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true" ? { rejectUnauthorized: false } : undefined
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS gyms (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      owner_name TEXT NOT NULL DEFAULT '',
      gym_type TEXT NOT NULL DEFAULT 'mixed',
      area TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      active BOOLEAN NOT NULL DEFAULT TRUE
    );

    ALTER TABLE gyms ADD COLUMN IF NOT EXISTS owner_name TEXT NOT NULL DEFAULT '';
    ALTER TABLE gyms ADD COLUMN IF NOT EXISTS gym_type TEXT NOT NULL DEFAULT 'mixed';
    ALTER TABLE gyms ADD COLUMN IF NOT EXISTS area TEXT NOT NULL DEFAULT '';

    CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'staff',
      can_upload_results BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE app_users ADD COLUMN IF NOT EXISTS gym_id BIGINT REFERENCES gyms(id);
    ALTER TABLE app_users ADD COLUMN IF NOT EXISTS phone TEXT;
    ALTER TABLE app_users ADD COLUMN IF NOT EXISTS can_upload_results BOOLEAN NOT NULL DEFAULT FALSE;
    CREATE UNIQUE INDEX IF NOT EXISTS app_users_phone_unique ON app_users(phone) WHERE phone IS NOT NULL AND phone <> '';

    CREATE TABLE IF NOT EXISTS gym_registration_requests (
      id BIGSERIAL PRIMARY KEY,
      gym_name TEXT NOT NULL,
      owner_name TEXT NOT NULL DEFAULT '',
      gym_type TEXT NOT NULL DEFAULT 'mixed',
      area TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL,
      username TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ,
      reviewed_by BIGINT REFERENCES app_users(id)
    );
    CREATE UNIQUE INDEX IF NOT EXISTS gym_requests_pending_username_unique ON gym_registration_requests(username) WHERE status='pending';
    CREATE UNIQUE INDEX IF NOT EXISTS gym_requests_pending_phone_unique ON gym_registration_requests(phone) WHERE status='pending';

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'app_users_role_check') THEN
        ALTER TABLE app_users DROP CONSTRAINT app_users_role_check;
      END IF;
      ALTER TABLE app_users ADD CONSTRAINT app_users_role_check
        CHECK (role IN ('superadmin','gym_admin','staff'));
    EXCEPTION WHEN duplicate_object THEN NULL;
    END $$;

    CREATE TABLE IF NOT EXISTS subscription_payments (
      id BIGSERIAL PRIMARY KEY,
      gym_id BIGINT NOT NULL REFERENCES gyms(id),
      subscriber_name TEXT NOT NULL,
      amount NUMERIC(12,2) NOT NULL CHECK (amount > 0),
      paid_at DATE NOT NULL DEFAULT CURRENT_DATE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      created_by BIGINT REFERENCES app_users(id)
    );
    CREATE INDEX IF NOT EXISTS subscription_payments_gym_paid_idx ON subscription_payments(gym_id, paid_at);

    CREATE TABLE IF NOT EXISTS subscribers (
      id BIGSERIAL PRIMARY KEY,
      public_id TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      phone TEXT NOT NULL DEFAULT '',
      tests JSONB NOT NULL DEFAULT '[]'::jsonb,
      total NUMERIC(12,2) NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      created_by BIGINT REFERENCES app_users(id)
    );
    ALTER TABLE subscribers ADD COLUMN IF NOT EXISTS gym_id BIGINT REFERENCES gyms(id);


    CREATE TABLE IF NOT EXISTS lab_tests (
      id BIGSERIAL PRIMARY KEY,
      category TEXT NOT NULL,
      name TEXT NOT NULL,
      price NUMERIC(12,2) NOT NULL CHECK (price >= 0),
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS lab_tests_active_category_idx ON lab_tests(active, category, name);
  `);

  // Preserve the existing first administrator while upgrading the old single-account schema.
  await pool.query("UPDATE app_users SET role='superadmin', gym_id=NULL WHERE role='admin'");
  const username = process.env.ADMIN_USERNAME.trim().toLowerCase();
  const passwordHash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
  await pool.query(
    `INSERT INTO app_users (username, password_hash, role)
     VALUES ($1, $2, 'superadmin')
     ON CONFLICT (username) DO NOTHING`,
    [username, passwordHash]
  );
}

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: "draft-7", legacyHeaders: false });
function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  try {
    if (!token) throw new Error("missing");
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "يلزم تسجيل الدخول من جديد" });
  }
}
function superAdminOnly(req, res, next) {
  if (req.user?.role !== "superadmin") return res.status(403).json({ error: "هذه الصلاحية للمدير الرئيسي فقط" });
  next();
}
function gymMemberOnly(req, res, next) {
  if (!["gym_admin", "staff"].includes(req.user?.role) || !req.user?.gymId) {
    return res.status(403).json({ error: "هذا الحساب غير مرتبط بجيم" });
  }
  next();
}
function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

app.get("/api/health", asyncRoute(async (_req, res) => {
  await pool.query("SELECT 1");
  res.json({ ok: true, database: "connected" });
}));

app.post("/api/auth/login", loginLimiter, asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!username || !password) return res.status(400).json({ error: "أدخلي البريد/اسم المستخدم وكلمة المرور" });
  const result = await pool.query(
    `SELECT u.id, u.username, u.password_hash, u.role, u.gym_id,
            u.can_upload_results, g.name AS gym_name, g.active AS gym_active
     FROM app_users u LEFT JOIN gyms g ON g.id=u.gym_id
     WHERE LOWER(u.username)=LOWER($1) OR u.phone=$1
     LIMIT 1`,
    [username]
  );
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash)) || (user.gym_id && !user.gym_active)) {
    return res.status(401).json({ error: "بيانات الدخول غير صحيحة أو الحساب موقوف" });
  }
  const gymId = user.gym_id ? String(user.gym_id) : null;
  const token = jwt.sign({
    sub: String(user.id), username: user.username, role: user.role,
    gymId, gymName: user.gym_name || null,
    canUploadResults: user.can_upload_results
  }, process.env.JWT_SECRET, { expiresIn: "8h" });
  res.json({ token, user: {
    username: user.username, role: user.role, gymId,
    gymName: user.gym_name || null, canUploadResults: user.can_upload_results
  }});
}));

// Public self-registration. New gym accounts stay pending until reviewed.
app.post("/api/registration/gym", loginLimiter, asyncRoute(async (req, res) => {
  const gymName = String(req.body.gymName || "").trim();
  const ownerName = String(req.body.ownerName || "").trim();
  const gymType = String(req.body.gymType || "");
  const area = String(req.body.area || "").trim();
  const phone = String(req.body.phone || "").replace(/\s+/g, "");
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!gymName || !ownerName || !["women","men","mixed"].includes(gymType) || !area || area.length > 80 || !phone || !username || password.length < 12) return res.status(400).json({ error: "اسم الجيم ورقم الهاتف واسم المستخدم وكلمة مرور من 12 حرفاً مطلوبة" });
  if (!/^\+?[0-9]{8,15}$/.test(phone)) return res.status(400).json({ error: "رقم الهاتف غير صحيح" });
  const duplicate = await pool.query("SELECT 1 FROM app_users WHERE LOWER(username)=LOWER($1) OR phone=$2 UNION ALL SELECT 1 FROM gym_registration_requests WHERE status='pending' AND (LOWER(username)=LOWER($1) OR phone=$2) LIMIT 1", [username, phone]);
  if (duplicate.rowCount) return res.status(409).json({ error: "اسم المستخدم أو رقم الهاتف مستخدم أو لديه طلب قيد المراجعة" });
  const passwordHash = await bcrypt.hash(password, 12);
  await pool.query("INSERT INTO gym_registration_requests (gym_name,owner_name,gym_type,area,phone,username,password_hash) VALUES ($1,$2,$3,$4,$5,$6,$7)", [gymName, ownerName, gymType, area, phone, username, passwordHash]);
  res.status(201).json({ message: "تم إرسال طلب التسجيل، وسيتم تفعيل الحساب بعد موافقة الإدارة" });
}));

app.get("/api/registration/gym", auth, superAdminOnly, asyncRoute(async (_req, res) => {
  const result = await pool.query("SELECT id,gym_name,owner_name,gym_type,area,phone,username,status,created_at FROM gym_registration_requests ORDER BY created_at DESC");
  res.json(result.rows);
}));

app.post("/api/registration/gym/:id/approve", auth, superAdminOnly, asyncRoute(async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const found = await client.query("SELECT * FROM gym_registration_requests WHERE id=$1 AND status='pending' FOR UPDATE", [req.params.id]);
    if (!found.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({ error: "الطلب غير موجود أو تمت مراجعته" }); }
    const request = found.rows[0];
    const gymResult = await client.query("INSERT INTO gyms (name,owner_name,gym_type,area) VALUES ($1,$2,$3,$4) RETURNING id,name,owner_name,gym_type,area,created_at,active", [request.gym_name, request.owner_name, request.gym_type, request.area]);
    const gym = gymResult.rows[0];
    await client.query("INSERT INTO app_users (username,phone,password_hash,role,gym_id) VALUES ($1,$2,$3,'gym_admin',$4)", [request.username, request.phone, request.password_hash, gym.id]);
    await client.query("UPDATE gym_registration_requests SET status='approved',reviewed_at=NOW(),reviewed_by=$1 WHERE id=$2", [Number(req.user.sub), request.id]);
    await client.query("COMMIT");
    res.json({ message: "تمت الموافقة وتفعيل حساب الجيم", gym: { ...gym, id: String(gym.id) } });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") return res.status(409).json({ error: "اسم المستخدم أو رقم الهاتف مرتبط بحساب آخر" });
    throw error;
  } finally { client.release(); }
}));

app.post("/api/registration/gym/:id/reject", auth, superAdminOnly, asyncRoute(async (req, res) => {
  const result = await pool.query("UPDATE gym_registration_requests SET status='rejected',reviewed_at=NOW(),reviewed_by=$1 WHERE id=$2 AND status='pending' RETURNING id,status", [Number(req.user.sub), req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: "الطلب غير موجود أو تمت مراجعته" });
  res.json({ message: "تم رفض الطلب", request: result.rows[0] });
}));
// Super Admin can create additional central administrators.
app.post("/api/admins", auth, superAdminOnly, asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!username || password.length < 12) {
    return res.status(400).json({ error: "اسم الدخول مطلوب وكلمة المرور يجب أن تكون 12 حرفاً على الأقل" });
  }
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    await pool.query(
      "INSERT INTO app_users (username,password_hash,role,gym_id) VALUES ($1,$2,'superadmin',NULL)",
      [username, passwordHash]
    );
    res.status(201).json({ username, role: "superadmin" });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "اسم الدخول مستخدم مسبقاً" });
    throw error;
  }
}));

app.get("/api/admins", auth, superAdminOnly, asyncRoute(async (_req, res) => {
  const result = await pool.query(
    "SELECT id, username, created_at FROM app_users WHERE role='superadmin' ORDER BY created_at ASC"
  );
  res.json(result.rows);
}));

// The central administrator creates each gym and its first responsible account together.
app.post("/api/gyms", auth, superAdminOnly, asyncRoute(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const ownerName = String(req.body.ownerName || "").trim();
  const gymType = String(req.body.gymType || "");
  const area = String(req.body.area || "").trim();
  const phone = String(req.body.phone || "").replace(/\s+/g, "");
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!name || !ownerName || !["women","men","mixed"].includes(gymType) || !area || area.length > 80 || !phone || !username || password.length < 12) {
    return res.status(400).json({ error: "اسم الجيم واسم المسؤول ورقم الهاتف واسم المستخدم وكلمة مرور من 12 حرفاً مطلوبة" });
  }
  if (!/^\+?[0-9]{8,15}$/.test(phone)) return res.status(400).json({ error: "رقم الهاتف غير صحيح" });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const gymResult = await client.query(
      "INSERT INTO gyms (name,owner_name,gym_type,area) VALUES ($1,$2,$3,$4) RETURNING id,name,owner_name,gym_type,area,created_at,active",
      [name, ownerName, gymType, area]
    );
    const gym = gymResult.rows[0];
    const passwordHash = await bcrypt.hash(password, 12);
    await client.query(
      "INSERT INTO app_users (username,phone,password_hash,role,gym_id) VALUES ($1,$2,$3,'gym_admin',$4)",
      [username, phone, passwordHash, gym.id]
    );
    await client.query("COMMIT");
    res.status(201).json({ gym: { ...gym, id: String(gym.id) }, managerUsername: username });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") return res.status(409).json({ error: "اسم المستخدم أو رقم الهاتف مستخدم مسبقاً" });
    throw error;
  } finally { client.release(); }
}));

app.get("/api/gyms", auth, superAdminOnly, asyncRoute(async (_req, res) => {
  const result = await pool.query(
    `SELECT g.id, g.name, g.owner_name, g.gym_type, g.area, g.active, g.created_at,
      COUNT(DISTINCT s.id)::int AS subscriber_count
     FROM gyms g LEFT JOIN subscribers s ON s.gym_id=g.id
     GROUP BY g.id ORDER BY g.created_at DESC`
  );
  res.json(result.rows);
}));

app.patch("/api/gyms/:id/status", auth, superAdminOnly, asyncRoute(async (req, res) => {
  const active = req.body.active;
  if (typeof active !== "boolean") return res.status(400).json({ error: "حالة الجيم غير صحيحة" });
  const result = await pool.query("UPDATE gyms SET active=$1 WHERE id=$2 RETURNING id,name,active", [active, req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: "الجيم غير موجود" });
  res.json(result.rows[0]);
}));


// Central medical test catalogue. Only the Super Admin can change names and prices.
app.get("/api/lab-tests", auth, asyncRoute(async (_req, res) => {
  const result = await pool.query(
    "SELECT id,category,name,price,active FROM lab_tests WHERE active=TRUE ORDER BY category,name"
  );
  res.json(result.rows);
}));

app.post("/api/lab-tests", auth, superAdminOnly, asyncRoute(async (req, res) => {
  const category = String(req.body.category || "").trim();
  const name = String(req.body.name || "").trim();
  const price = Number(req.body.price);
  if (!category || category.length > 80 || !name || name.length > 120 || !Number.isFinite(price) || price < 0) {
    return res.status(400).json({ error: "أدخلي تصنيف التحليل واسمه وسعر صحيح" });
  }
  const result = await pool.query(
    "INSERT INTO lab_tests (category,name,price) VALUES ($1,$2,$3) RETURNING id,category,name,price,active",
    [category,name,price]
  );
  res.status(201).json(result.rows[0]);
}));

app.patch("/api/lab-tests/:id", auth, superAdminOnly, asyncRoute(async (req, res) => {
  const category = String(req.body.category || "").trim();
  const name = String(req.body.name || "").trim();
  const price = Number(req.body.price);
  const active = req.body.active === undefined ? true : req.body.active;
  if (!category || category.length > 80 || !name || name.length > 120 || !Number.isFinite(price) || price < 0 || typeof active !== "boolean") {
    return res.status(400).json({ error: "بيانات التحليل أو السعر غير صحيحة" });
  }
  const result = await pool.query(
    "UPDATE lab_tests SET category=$1,name=$2,price=$3,active=$4,updated_at=NOW() WHERE id=$5 RETURNING id,category,name,price,active",
    [category,name,price,active,req.params.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "التحليل غير موجود" });
  res.json(result.rows[0]);
}));

app.get("/api/subscribers", auth, asyncRoute(async (req, res) => {
  let result;
  if (req.user.role === "superadmin") {
    const gymId = req.query.gymId ? Number(req.query.gymId) : null;
    result = gymId
      ? await pool.query("SELECT public_id AS id,name,phone,tests,total,created_at AS created,gym_id AS \"gymId\" FROM subscribers WHERE gym_id=$1 ORDER BY created_at DESC", [gymId])
      : await pool.query("SELECT public_id AS id,name,phone,tests,total,created_at AS created,gym_id AS \"gymId\" FROM subscribers ORDER BY created_at DESC");
  } else {
    if (!req.user.gymId) return res.status(403).json({ error: "الحساب غير مرتبط بجيم" });
    result = await pool.query(
      "SELECT public_id AS id,name,phone,tests,total,created_at AS created FROM subscribers WHERE gym_id=$1 ORDER BY created_at DESC",
      [Number(req.user.gymId)]
    );
  }
  res.json(result.rows);
}));

app.post("/api/subscribers", auth, gymMemberOnly, asyncRoute(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const phone = String(req.body.phone || "").trim();
  const testIds = Array.isArray(req.body.testIds) ? [...new Set(req.body.testIds.map(Number).filter(Number.isInteger))].slice(0, 50) : [];
  if (!name || !Number.isFinite(Number(req.body.total || 0)) || !testIds.length) return res.status(400).json({ error: "أدخلي اسم المشترك واختاري تحليلاً واحداً على الأقل" });
  const selected = await pool.query("SELECT id,category,name,price FROM lab_tests WHERE active=TRUE AND id = ANY($1::bigint[])", [testIds]);
  if (selected.rowCount !== testIds.length) return res.status(400).json({ error: "بعض التحاليل المختارة غير متاحة، حدّثي القائمة" });
  const tests = selected.rows.map(t => ({ id: String(t.id), category: t.category, name: t.name, price: Number(t.price) }));
  const total = tests.reduce((sum,t) => sum + t.price, 0);
  const publicId = "LAB-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7).toUpperCase();
  const result = await pool.query(
    `INSERT INTO subscribers (public_id,name,phone,tests,total,created_by,gym_id)
     VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7)
     RETURNING public_id AS id,name,phone,tests,total,created_at AS created`,
    [publicId, name, phone, JSON.stringify(tests), total, Number(req.user.sub), Number(req.user.gymId)]
  );
  res.status(201).json(result.rows[0]);
}));

// Paid daily subscriptions are the source of gym revenue. Unpaid entries are not accepted.
app.post("/api/subscriptions", auth, gymMemberOnly, asyncRoute(async (req, res) => {
  const subscriberName = String(req.body.subscriberName || "").trim();
  const amount = Number(req.body.amount);
  const paidAt = String(req.body.paidAt || "").trim();
  if (!subscriberName || !Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ error: "اسم المشترك والمبلغ المدفوع مطلوبان، ولا يُسجل اشتراك بدون دفع" });
  }
  if (paidAt && !/^\d{4}-\d{2}-\d{2}$/.test(paidAt)) {
    return res.status(400).json({ error: "تاريخ الدفع غير صحيح" });
  }
  const result = await pool.query(
    `INSERT INTO subscription_payments (gym_id,subscriber_name,amount,paid_at,created_by)
     VALUES ($1,$2,$3,COALESCE(NULLIF($4,'')::date,CURRENT_DATE),$5)
     RETURNING id,subscriber_name,amount,paid_at,created_at`,
    [Number(req.user.gymId), subscriberName, amount, paidAt, Number(req.user.sub)]
  );
  res.status(201).json(result.rows[0]);
}));

app.get("/api/revenue", auth, asyncRoute(async (req, res) => {
  const from = String(req.query.from || "").trim();
  const to = String(req.query.to || "").trim();
  const requestedGym = req.query.gymId ? Number(req.query.gymId) : null;
  if ((from && !/^\d{4}-\d{2}-\d{2}$/.test(from)) || (to && !/^\d{4}-\d{2}-\d{2}$/.test(to))) {
    return res.status(400).json({ error: "الفترة المحددة غير صحيحة" });
  }
  if (from && to && from > to) return res.status(400).json({ error: "تاريخ البداية يجب أن يسبق تاريخ النهاية" });
  let gymId = null;
  if (req.user.role === "superadmin") gymId = requestedGym;
  else if (["gym_admin","staff"].includes(req.user.role) && req.user.gymId) gymId = Number(req.user.gymId);
  else return res.status(403).json({ error: "غير مصرح بعرض الإيرادات" });
  const params = [];
  const conditions = [];
  if (gymId) { params.push(gymId); conditions.push(`p.gym_id=${params.length}`); }
  if (from) { params.push(from); conditions.push(`p.paid_at >= ${params.length}::date`); }
  if (to) { params.push(to); conditions.push(`p.paid_at <= ${params.length}::date`); }
  const where = conditions.length ? "WHERE " + conditions.join(" AND ") : "";
  const result = await pool.query(
    `SELECT p.id,p.gym_id AS "gymId",g.name AS "gymName",p.subscriber_name AS "subscriberName",
            p.amount,p.paid_at AS "paidAt",p.created_at AS "createdAt"
     FROM subscription_payments p JOIN gyms g ON g.id=p.gym_id ${where}
     ORDER BY p.paid_at DESC,p.id DESC`, params
  );
  const total = result.rows.reduce((sum,row)=>sum+Number(row.amount),0);
  res.json({ total, count: result.rowCount, rows: result.rows });
}));

// A gym administrator may create staff only inside their own gym.
app.post("/api/gym/staff", auth, gymMemberOnly, asyncRoute(async (req, res) => {
  if (req.user.role !== "gym_admin") return res.status(403).json({ error: "إضافة الموظفين لمسؤول الجيم فقط" });
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const canUpload = req.body.canUploadResults === true;
  if (!username || password.length < 12) return res.status(400).json({ error: "اسم الدخول مطلوب وكلمة المرور يجب أن تكون 12 حرفاً على الأقل" });
  try {
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      "INSERT INTO app_users (username,password_hash,role,gym_id,can_upload_results) VALUES ($1,$2,'staff',$3,$4)",
      [username, hash, Number(req.user.gymId), canUpload]
    );
    res.status(201).json({ username, role: "staff", gymId: req.user.gymId, canUploadResults: canUpload });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "اسم الدخول مستخدم مسبقاً" });
    throw e;
  }
}));

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "حدث خطأ داخلي" });
});

const port = Number(process.env.PORT || 3000);
initDb().then(() => app.listen(port, "0.0.0.0", () => console.log("Lab API listening on", port)))
  .catch(err => { console.error("Database initialization failed", err); process.exit(1); });
