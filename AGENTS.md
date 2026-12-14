# AGENTS.md

DocSign: a monolithic Flask e-signature web app (PDF upload → define signature areas → sign/distribute/guest-sign → merged PDF). Primarily Chinese UI with English i18n. Production: `https://docs.tsaopc.cn` behind Nginx (ProxyFix is wired in `app.py`). Git repo: `https://github.com/dqf514/docsign.git` (branch `main`). No tests, linters, or CI exist — verify by running the app.

## Run / verify

- Use the checked-in virtualenv: `venv\Scripts\python app.py` (dev server on `0.0.0.0:5016`). Production is gunicorn (per code comments), so import-time side effects must work outside `__main__`.
- **`.env` with `SECRET_KEY` is required** (copy `.env.example`, generate a key via `python -c "import secrets; print(secrets.token_hex(32))"`). The app raises `RuntimeError` and refuses to start without it. On Windows, write `.env` **without a BOM** (PowerShell `Set-Content -Encoding UTF8` adds one and silently breaks python-dotenv parsing).
- Smoke suite: `venv\Scripts\python tests\smoke_test.py` — zero-dependency regression checks (compile, templates, app import, migration, security helpers). **Run after any change, before deploy.**
- Deployment template + backup checklist: see `DEPLOY.md` (no internal info in it).
- Always run from the repo root: `uploads/`, `output/`, `sessions/`, and the SQLite DB use relative paths.
- Config comes from env vars via `load_dotenv()`; no `.env` is committed. See `SECRET_KEY`, `DATABASE_URL`, `MAIL_*` in `app.py` config block.

## Architecture

- `app.py` (~4,800 lines) contains essentially all routes; the only blueprint is `authservice/` (`password_bp`). Don't look for other packages.
- `authservice/` — standalone password-protection service for static pages; stores data in JSON files under `authservice/data/` (not the DB). See `PASSWORD_SERVICE_GUIDE.md`. Its verify API is CSRF-exempt and CORS-open.
- `models.py` — SQLAlchemy models (User, SignatureSession, areas, signatures, email/SSO/Graph configs).
- `utils.py` — PDF manipulation, email sending, captcha, password hashing (bcrypt). PDF work uses PyMuPDF (`import fitz`); PyPDF2/reportlab are in requirements but the main flows use `fitz`.
- `translations.py` — the actual i18n: one huge dict + `get_text()`. New UI strings go through it, not Flask-Babel (Babel is in requirements.txt but unused).
- `sso_auth.py` + `ms_graph_api.py` — Microsoft 365 SAML SSO and Azure AD user search; configs live in DB tables managed via `/admin/sso` and `/admin/graph-api`.

## Database gotchas

- SQLite at `instance/docsign.db` (Flask instance folder). There is no Alembic/flask-migrate.
- Schema changes are two-step: add the column to the model in `models.py` **and** add an `ALTER TABLE` clause to `ensure_schema_migrations()` in `app.py` (~line 118), which runs raw DDL at import time. Errors there are caught and only printed — if a new column silently doesn't exist, check startup output.
- `db.create_all()` also runs at import time, so never import `app` in a way that assumes a clean DB or no side effects.

## Conventions (non-obvious)

- Time: never `datetime.now()`/`utcnow()` — the codebase uses `timezone_utils.get_beijing_time_naive()` and friends everywhere (business times are Beijing time, stored naive). Match this.
- CSRF protection is global (`CSRFProtect(app)`); any JSON API called cross-origin or without a token must be explicitly `csrf.exempt(...)`-ed (see `verify_password`).
- File uploads are capped at 16 MB (`MAX_CONTENT_LENGTH`).
- Admin checks use `current_user.role == 'admin'` (see `admin_required` in `authservice/routes.py`).
- `static/file/` holds self-contained static project pages served alongside the app; `static/vendor/` is vendored third-party JS/CSS — don't hand-edit those.
- Code comments and much UI copy are in Chinese; keep that style when editing nearby code.
- Side effects (sending email) must happen **after** `db.session.commit()` — setup routes collect `pending_emails` and flush post-commit. Do not revert this order (a rolled-back transaction would leave signers with dead-link invitation emails).
