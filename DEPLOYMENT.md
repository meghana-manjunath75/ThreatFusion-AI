# ThreatFusion AI — Deployment & Operations Guide

## 1. Python Environment & Root Dependencies
Create an isolated virtual environment and install pinned root dependencies (`scikit-learn==1.8.0` is preserved for pickled model compatibility):
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
On Linux/macOS:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 2. Environment & Production Security Configuration
1. Copy `.env.example` to `.env` (never commit `.env` with real secrets):
   - `THREATFUSION_ENV`: `development` (default) or `production`.
   - `THREATFUSION_HOST`: Defaults to `127.0.0.1` (loopback-only). Set `0.0.0.0` only behind a TLS reverse proxy.
   - `THREATFUSION_PORT`: Defaults to `5000`.
   - `THREATFUSION_API_KEY`: Shared secret for `/api/*` endpoints (except `/api/health` and `/api/*/health`). **Mandatory (`>= 16` chars, non-placeholder) when `THREATFUSION_ENV=production`**.
   - `THREATFUSION_CORS_ORIGINS`: Comma-separated allowed origins (`*` is rejected in production mode).
   - `THREATFUSION_ALLOWED_EXTENSION_IDS`: Comma-separated Chrome extension IDs permitted for CORS in production mode.
   - `THREATFUSION_TRUST_PROXY`: Set `true` only behind a trusted reverse proxy so `X-Forwarded-For` and `X-Forwarded-Proto` are honored safely.
   - `THREATFUSION_REQUIRE_HTTPS`: Enforce HTTPS for all non-loopback requests (always enabled when `THREATFUSION_ENV=production`).
   - `THREATFUSION_RATE_LIMIT_PER_MIN`: Sliding-window per-IP cap (default `180`, must be `> 0` in production).
   - `THREATFUSION_DB_PATH`: SQLite path (defaults to `integration/data/threatfusion.db`).
   - `THREATFUSION_LLM_API_KEY` / `OPENAI_API_KEY`: Optional external LLM key for AI Copilot; if unset, Copilot uses local grounded fallback mode.

---

## 3. Database Initialization & Persistence
SQLite tables and indexes (`scan_events`, `indicators`, `incidents`, `analyst_feedback`, `tested_samples`) are initialized automatically on startup via `integration.storage.db.init_db()`.
To persist data across container/host restarts, mount or back up `integration/data/` (or set `THREATFUSION_DB_PATH`).

---

## 4. Backend Startup
```bash
python app.py
```
- Runs the unified Flask + Flask-SocketIO server (`async_mode="threading"`) on `THREATFUSION_HOST:THREATFUSION_PORT` (default `127.0.0.1:5000`).
- **Production deployment:** Terminate TLS at Nginx / Caddy, set `THREATFUSION_ENV=production`, `THREATFUSION_TRUST_PROXY=true`, a strong `THREATFUSION_API_KEY`, explicit `THREATFUSION_CORS_ORIGINS`, and `THREATFUSION_ALLOWED_EXTENSION_IDS`, and proxy `/api/*` and `/socket.io/*` (with WebSocket upgrade headers) to the backend.

---

## 5. Frontend Startup & Production Build
Development server:
```bash
cd frontend
npm install
npm run dev
```
Production static build (outputs to `frontend/dist/`):
```bash
cd frontend
npm install
npm run build
```

---

## 6. Chrome Extension Installation & Packaging
- **Developer / Unpacked:** Open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked**, and select `chrome_extension/`.
- **Release Packaging:** Validate `manifest.json` and build a clean release zip excluding `tests/`, docs, and temporary files:
  ```bash
  python scripts/package_extension.py
  ```
  Outputs `dist/threatfusion-extension-v1.0.0.zip`.
- **Remote Backend Configuration:** In Extension Dashboard → Settings, configure `https://...` for any non-localhost `Backend API URL` (HTTP is permitted only for `127.0.0.1` / `localhost`) and enter your `THREATFUSION_API_KEY`.

---

## 7. Health Checks
- Unified Health: `GET http://127.0.0.1:5000/api/health`
- Module Health: `GET /api/email/health`, `GET /api/url/health`, `GET /api/network/health`
- Expected status: `200 OK` with `"status": "healthy"` and all 3 modules `"available": true`.

---

## 8. Troubleshooting
- **`TypeError: Tree.__cinit__() takes exactly 4 positional arguments`:** Caused by `scikit-learn >= 1.10.0` unpickling models serialized with `1.8.0`. Install from root `requirements.txt` (`scikit-learn==1.8.0`).
- **`ModuleNotFoundError: No module named 'flask_socketio'`:** Ensure `.venv` is activated and `pip install -r requirements.txt` was run.
- **Pipeline tests fail with `FileNotFoundError`:** Raw datasets are gitignored; see [docs/DATASET_RESTORATION.md](docs/DATASET_RESTORATION.md) and run `python scripts/verify_datasets.py`.
- **Remote HTTP backend rejected in extension:** Non-localhost `backendUrl` requires `https://` to protect `X-API-Key` and URL telemetry in transit.
- **Custom blocklist rules not blocking:** Check Extension Dashboard → **Custom Domain Blocklist** (`DNR Verified`) and ensure **Enable Browser Protection** is checked; click **Sync & Verify DNR** if needed.
