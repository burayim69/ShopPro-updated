# ShopPro — Deployment Guide

## What changed to make this deploy-ready

- **Postgres is now required everywhere** (local and deployed). SQLite support
  was removed. The app raises a clear startup error if `DATABASE_URL` is
  missing or isn't a Postgres URL.
- **Fixed a bug that would have broken every deploy:** the database
  tables/default users were only created when running `python app.py`
  directly. Gunicorn (what actually runs in production) never triggered
  that, so the live site would have 500'd on first request. This is now
  fixed — it runs on import, which gunicorn does trigger.
- **Fixed the `Procfile`:** it wasn't binding to the `$PORT` your host
  assigns, which would have caused Render/Railway health checks to fail.
  It also now uses `--preload` so the database only gets initialized once,
  even with multiple worker processes.
- **Closed a path-tampering issue** in the Excel import "confirm" step
  (it trusted a client-editable hidden field with a server file path;
  now it uses the signed session instead).
- Added `.env.example` (the old `.env` in your zip was actually a
  documentation template, not something usable — see below).
- Added HSTS header, DB connection recycling, Python version pinning
  (`runtime.txt` / `.python-version`).

## 1. Local setup (you said Postgres is already installed)

```bash
# Create the local database once:
createdb shoppro

# Copy the template and edit it:
cp .env.example .env
```

Open `.env` and fill in:
- `SECRET_KEY` — generate with `python -c "import secrets; print(secrets.token_hex(32))"`
- `DATABASE_URL` — e.g. `postgresql+psycopg2://postgres:yourpassword@localhost:5432/shoppro`
- `OWNER_USERNAME` / `OWNER_PASSWORD`, `WORKER_USERNAME` / `WORKER_PASSWORD` — pick real ones
- `SESSION_COOKIE_SECURE=false` — needed locally since you're on `http://`, not `https://`

Then:

```bash
pip install -r requirements.txt
python app.py
```

Visit `http://localhost:5000`. Tables and your two accounts are created
automatically on first run.

## 2. Deploying on Render

1. Push this repo to GitHub (see §4 below — nothing sensitive is in git).
2. In Render: **New → PostgreSQL** — create a database, note the
   **Internal Database URL**.
3. **New → Web Service** → connect your repo.
   - Build command: `pip install -r requirements.txt`
   - Start command: leave blank (Render reads the `Procfile`) or paste:
     `gunicorn --preload --worker-class gthread --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT app:app`
4. Under **Environment**, add:
   - `SECRET_KEY` — a real generated value (not the .env.example placeholder)
   - `DATABASE_URL` — the Internal Database URL from step 2
   - `OWNER_USERNAME`, `OWNER_PASSWORD`, `WORKER_USERNAME`, `WORKER_PASSWORD`
   - `SESSION_COOKIE_SECURE` — you can omit this; it defaults to `true`, which is correct on Render (HTTPS).
5. Deploy. First boot creates the tables and your two accounts.

**Important — file storage is not persistent on Render's free/standard web
service disk.** Receipt image uploads (`static/uploads/`) and anything
written to `instance/` (backup files) will be **wiped on every redeploy or
restart**. If you need uploaded receipts to survive redeploys, add a
[Render Persistent Disk](https://render.com/docs/disks) mounted at
`static/uploads` (and `instance` if you rely on local backup downloads).
This doesn't affect your actual data — that's safely in Postgres — only
uploaded receipt images and local backup files.

## 3. Deploying on Railway

1. Push this repo to GitHub.
2. In Railway: **New Project → Deploy from GitHub repo**.
3. **New → Database → PostgreSQL** in the same project. Railway auto-injects
   a `DATABASE_URL` reference variable you can link to your web service
   (Variables tab → Add Reference → pick the Postgres `DATABASE_URL`).
4. On the web service's **Variables** tab, add:
   - `SECRET_KEY`, `OWNER_USERNAME`, `OWNER_PASSWORD`, `WORKER_USERNAME`, `WORKER_PASSWORD`
   - (`DATABASE_URL` should already be linked from step 3)
5. Railway reads the `Procfile` automatically and uses `$PORT` it assigns —
   no extra config needed since the Procfile already binds to it.
6. Same persistent-storage caveat as Render applies here — Railway's
   default filesystem is ephemeral per deploy; use a
   [Railway Volume](https://docs.railway.com/reference/volumes) mounted at
   `static/uploads` (and `instance`) if you need uploads to survive
   redeploys.

## 4. What's safe to commit to GitHub

Already handled by `.gitignore`:
- `.env` (your real secrets) — never committed
- `instance/` (local db backups, the old file-based secret key fallback)
- `*.db`, `*.sqlite*`, `*.dump`

`.env.example` **is** committed — it has no real secrets, just placeholders,
so that's fine and expected.

## 5. One more thing worth doing before you go live

If you leave `OWNER_PASSWORD` / `WORKER_PASSWORD` unset, the app generates
a random one-time password and **prints it to the server logs** on first
boot, then forces a password change on first login. That's a fine safety
net, but for a real deployment it's better to just set real passwords as
environment variables up front so nothing sensitive ever touches the logs.
