# Lab Management API

Private Node.js API for the laboratory management app.

## Required Render environment variables

- `DATABASE_URL`: Render PostgreSQL **Internal Database URL** (keep secret).
- `JWT_SECRET`: a long random secret (at least 32 random bytes).
- `ADMIN_USERNAME`: initial administrator username.
- `ADMIN_PASSWORD`: initial administrator password (12+ characters).

Optional:
- `DATABASE_SSL=true` only if using an external PostgreSQL connection. For Render internal networking in the same region, leave unset.

The API creates its database tables at startup. It exposes:
- `GET /api/health`
- `POST /api/auth/login`
- `GET /api/subscribers` (authenticated)
- `POST /api/subscribers` (authenticated)
- `POST /api/users` (admin only)

Do not enter real patient data until authentication, HTTPS deployment, database connectivity, backups, and file storage have been tested. PDF storage is not implemented yet.
