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
    CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin','staff')),
      can_upload_results BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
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
  `);

  const username = process.env.ADMIN_USERNAME.trim();
  const passwordHash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
  await pool.query(
    `INSERT INTO app_users (username, password_hash, role)
     VALUES ($1, $2, 'admin')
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
function adminOnly(req, res, next) {
  if (req.user?.role !== "admin") return res.status(403).json({ error: "هذه الصلاحية للمدير فقط" });
  next();
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected" });
  } catch {
    res.status(503).json({ ok: false, database: "unavailable" });
  }
});

app.post("/api/auth/login", loginLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!username || !password) return res.status(400).json({ error: "أدخلي اسم المستخدم وكلمة المرور" });
  const result = await pool.query("SELECT id, username, password_hash, role, can_upload_results FROM app_users WHERE username=$1", [username]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
  }
  const token = jwt.sign({ sub: String(user.id), username: user.username, role: user.role, canUploadResults: user.can_upload_results }, process.env.JWT_SECRET, { expiresIn: "8h" });
  res.json({ token, user: { username: user.username, role: user.role, canUploadResults: user.can_upload_results } });
});

app.get("/api/subscribers", auth, async (_req, res) => {
  const result = await pool.query("SELECT public_id AS id, name, phone, tests, total, created_at AS created FROM subscribers ORDER BY created_at DESC");
  res.json(result.rows);
});

app.post("/api/subscribers", auth, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const phone = String(req.body.phone || "").trim();
  const tests = Array.isArray(req.body.tests) ? req.body.tests.filter(x => typeof x === "string").slice(0, 50) : [];
  const total = Number(req.body.total || 0);
  if (!name || !Number.isFinite(total) || total < 0) return res.status(400).json({ error: "بيانات المشترك غير مكتملة" });
  const publicId = "LAB-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7).toUpperCase();
  const result = await pool.query(
    `INSERT INTO subscribers (public_id,name,phone,tests,total,created_by)
     VALUES ($1,$2,$3,$4::jsonb,$5,$6)
     RETURNING public_id AS id,name,phone,tests,total,created_at AS created`,
    [publicId, name, phone, JSON.stringify(tests), total, Number(req.user.sub)]
  );
  res.status(201).json(result.rows[0]);
});

app.post("/api/users", auth, adminOnly, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const role = req.body.role === "admin" ? "admin" : "staff";
  const canUpload = req.body.canUploadResults === true;
  if (!username || password.length < 12) return res.status(400).json({ error: "اسم المستخدم مطلوب وكلمة المرور يجب أن تكون 12 حرفاً على الأقل" });
  try {
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      "INSERT INTO app_users (username,password_hash,role,can_upload_results) VALUES ($1,$2,$3,$4)",
      [username, hash, role, canUpload]
    );
    res.status(201).json({ username, role, canUploadResults: canUpload });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "اسم المستخدم مستخدم مسبقاً" });
    throw e;
  }
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "حدث خطأ داخلي" });
});

const port = Number(process.env.PORT || 3000);
initDb().then(() => app.listen(port, "0.0.0.0", () => console.log("Lab API listening on", port)))
  .catch(err => { console.error("Database initialization failed", err); process.exit(1); });
