# ThreatFusion AI — Controlled-Production Operator Runbook

> **Scope:** Authoritative operational handover for controlled production / pilot deployments using `app.py` (`gevent` + `gevent-websocket`), Caddy 2 TLS termination (`deploy/Caddyfile.example`), built React frontend (`frontend/dist/`), and Chrome MV3 extension (`dist/threatfusion-extension-v1.0.0.zip`). Never commit or log real credentials.

---

## 1. Installation & Configuration

1. Create isolated Python virtual environment and install exact pinned dependencies (`scikit-learn==1.8.0` required for pretrained ML artifacts):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. Install frontend dependencies from lockfile and build static assets (`VITE_API_BASE_URL` intentionally empty for same-origin TLS proxy):
   ```powershell
   Push-Location frontend
   npm ci
   npm run build
   Pop-Location
   ```
3. Create `.env` (gitignored, file permissions restricted to the service account):
   - `THREATFUSION_ENV=production`
   - `THREATFUSION_HOST=127.0.0.1`
   - `THREATFUSION_PORT=5000`
   - `THREATFUSION_TRUST_PROXY=true`
   - `THREATFUSION_REQUIRE_HTTPS=true`
   - `THREATFUSION_RATE_LIMIT_PER_MIN=180`
   - `THREATFUSION_SESSION_TTL_SEC=28800`
   - `THREATFUSION_CORS_ORIGINS=https://<your-soc-domain>`
   - `THREATFUSION_ALLOWED_EXTENSION_IDS=<published-or-unpacked-extension-id>`
   - `THREATFUSION_DB_PATH=<persistent-sqlite-path>/threatfusion.db`

---

## 2. TLS Certificate Provisioning

- **Public Domain:** Allow Caddy 2 (`{$THREATFUSION_DOMAIN}` in `deploy/Caddyfile.example`) to manage Let's Encrypt ACME certificates automatically, ensuring ports `80` and `443` are reachable and insecure HTTP redirects (`301`/`308`) to HTTPS.
- **Internal / Private PKI:** Issue an X.509 certificate matching your DNS/IP SANs signed by your internal CA (root CA with `basicConstraints=CA:TRUE`, `keyUsage=keyCertSign,cRLSign`), set `tls /path/to/server.crt /path/to/server.key` in `Caddyfile`, and distribute the internal Root CA cert to managed endpoints.

---

## 3. API Key & Session-Secret Provisioning

Generate high-entropy secrets out-of-band (never hardcode or place in `VITE_*` variables):
```powershell
.\.venv\Scripts\python.exe -c "import secrets; print('API_KEY=', secrets.token_urlsafe(32)); print('SESSION_SECRET=', secrets.token_urlsafe(32))"
```
- Populate `THREATFUSION_API_KEY` (`>= 16` chars) and `THREATFUSION_SESSION_SECRET` in the server `.env` / OS secret manager.
- **Note:** Leaving `THREATFUSION_SESSION_SECRET` unset binds sessions to an ephemeral process key (restarting `app.py` invalidates all active browser sessions). Setting `THREATFUSION_SESSION_SECRET` allows sessions to survive controlled restarts while binding signatures to the active `THREATFUSION_API_KEY` digest.
- **Rotation:** Updating either `THREATFUSION_API_KEY` or `THREATFUSION_SESSION_SECRET` and restarting `app.py` immediately invalidates previously issued `threatfusion_session` cookies.

---

## 4. Backend & Frontend Startup

Start backend (`gevent` + `gevent-websocket` production WSGI; backend refuses Werkzeug in production mode) and Caddy 2 TLS reverse proxy:
```powershell
# Terminal / Service 1: Backend (127.0.0.1 loopback only)
.\.venv\Scripts\python.exe app.py

# Terminal / Service 2: Caddy 2 serving frontend/dist + /api/* + /socket.io/*
caddy run --config deploy/Caddyfile.example
```
Verify readiness:
- `GET https://<your-soc-domain>/api/health` -> `200` (`"status": "healthy"`, all 3 ML modules `"available": true`).
- `GET https://<your-soc-domain>/api/auth/status` -> `200` (`"auth_required": true`).
- Open `https://<your-soc-domain>/`, click **Sign In**, and authenticate with `THREATFUSION_API_KEY` to receive an `HttpOnly`, `SameSite=Lax`, `Secure` session cookie.

---

## 5. Database Backup & Recovery

ThreatFusion stores scans, incidents, feedback, and alerts in SQLite (`THREATFUSION_DB_PATH`, default `integration/data/threatfusion.db`).
- **Online Consistent Backup (PowerShell / Python `sqlite3.backup` API):**
  ```powershell
  .\.venv\Scripts\python.exe -c "import sqlite3; src=sqlite3.connect('integration/data/threatfusion.db'); dst=sqlite3.connect('backups/threatfusion-backup.db'); src.backup(dst); dst.close(); src.close()"
  ```
- **Recovery:**
  1. Stop `app.py` gracefully (`SIGINT` / `SIGTERM`).
  2. Preserve the corrupted DB copy aside for forensics.
  3. Restore the verified backup `.db` to `THREATFUSION_DB_PATH`.
  4. Restart `app.py` and verify `/api/intelligence/incidents` returns expected records.

---

## 6. Logs & Monitoring

- **Backend & Proxy Logs:** Capture stdout/stderr from `app.py` and Caddy JSON access/error logs into OS journal/log rotation. Never enable verbose header/body dumps (`X-API-Key` and `Cookie` headers must remain excluded).
- **Liveness Checks:** Poll `GET /api/health` (unauthenticated) and alert if status transitions from `"healthy"` to `"degraded"` or `503`.
- **Rate Limiting & Security Events:** Monitor HTTP `401`/`403`/`429` spikes in Caddy logs and verify `@socketio.on("connect")` rejections track unauthorized WebSocket attempts.

---

## 7. Restart & Recovery Procedures

1. Send `SIGINT` or `SIGTERM` to `app.py` (`[ThreatFusion] Received signal ...; shutting down gracefully.`). Wait up to 5 seconds for `WSGIServer.stop(timeout=5)`.
2. Restart `app.py` under the service manager.
3. Confirm startup log prints `[ThreatFusion] Serving production gevent+WebSocket WSGI on ...` and `/api/health` returns `200`.
4. Reload Caddy without dropping TLS listeners (`caddy reload --config deploy/Caddyfile.example`) if static `frontend/dist/` assets or proxy rules change.

---

## 8. Chrome Extension Installation & Updates

- **Build Verified ZIP:** `.\.venv\Scripts\python.exe scripts\package_extension.py` -> `dist/threatfusion-extension-v1.0.0.zip`. Verify SHA-256 checksum before distribution.
- **Distribution Routes:** Follow `docs/CHROME_WEB_STORE_SUBMISSION.md` for Chrome Web Store release preparation or `docs/CHROME_WEB_STORE_JUSTIFICATION.md` for enterprise `.crx` / `ExtensionInstallForcelist` policy or manual `Load unpacked` steps.
- **Post-Install Config:** In Extension Dashboard -> Settings, set `Backend API URL` to `https://<your-soc-domain>`, provide `THREATFUSION_API_KEY`, verify `Enable Browser Protection`, and confirm `DNR Verified` custom rules remain active offline and across restarts.

---

## 9. Security Incident Response

1. **Suspected API Key or Session Compromise:**
   - Rotate `THREATFUSION_API_KEY` and `THREATFUSION_SESSION_SECRET` immediately, update backend service environment, and restart `app.py` (immediately invalidates all existing session cookies and API keys).
   - Re-issue the rotated key to authorized SOC analysts and managed extension configurations.
2. **Suspected Unauthorized Origin or Browser Exposure:**
   - Verify `THREATFUSION_CORS_ORIGINS` and `THREATFUSION_ALLOWED_EXTENSION_IDS` contain only trusted origins/IDs.
   - Audit recent `events` and `incidents` records in SQLite (`THREATFUSION_DB_PATH`).
3. **Emergency Domain Containment:**
   - Analysts/users add malicious domains directly in Extension Dashboard -> **Custom Domain Blocklist** for immediate offline-capable MV3 DNR `redirect` blocking (`warning/warning.html`), independent of backend availability.
