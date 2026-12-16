# ThreatFusion AI — Frontend & Backend Authentication Architecture

## 1. Threat Model & Why `VITE_*` Secrets Are Prohibited

- Static Vite builds embed every `VITE_*` environment variable as plaintext in `frontend/dist/assets/*.js`. Any user who loads the web dashboard can inspect the bundle.
- **Rule:** Never place `THREATFUSION_API_KEY` or any secret in `VITE_*` variables, HTML templates, source code, `localStorage`, or `sessionStorage`.

## 2. Chosen Production Deployment Model (Same-Origin Reverse Proxy + HttpOnly Session)

```
Browser (frontend/dist) ──HTTPS──▶ Caddy / Nginx Reverse Proxy ──HTTP (loopback)──▶ app.py (gevent + Socket.IO)
                                      ├── /            -> static React SPA
                                      ├── /api/*       -> Flask REST API
                                      └── /socket.io/* -> WebSocket + Polling
```

### Flow
1. **Unauthenticated Public Checks:** `GET /api/health`, `GET /api/<module>/health`, and `GET /api/auth/status` remain publicly readable without credentials so readiness probes and the initial health pill work cleanly.
2. **Operator Sign-In (`POST /api/auth/session`):**
   - When `THREATFUSION_API_KEY` (or `THREATFUSION_ENV=production`) is enabled, protected `/api/*` endpoints return `401` and the UI surfaces a Sign-In banner and modal (`AuthModal.jsx`).
   - Submitting the API key sends `X-API-Key` strictly to a **trusted same-origin** endpoint (`isTrustedApiBaseUrl`), validated in `integration/security.py` via constant-time `hmac.compare_digest`.
   - The server sets an HMAC-SHA256 signed **`HttpOnly; SameSite=Lax; Path=/`** cookie (`threatfusion_session`, with `Secure` enforced over HTTPS / `THREATFUSION_TRUST_PROXY=true`) and discards the raw API key from JS state.
   - The cookie payload (`<issued>.<exp>.<nonce>.<sig>`) is signed with an ephemeral CSPRNG server secret (or `THREATFUSION_SESSION_SECRET`) bound to a SHA-256 digest of `THREATFUSION_API_KEY` — rotating `THREATFUSION_API_KEY` invalidates existing sessions immediately without ever storing the raw key inside the cookie.
3. **CSRF & CORS Protection:**
   - All mutating cookie-authenticated requests (`POST`, `PUT`, `PATCH`, `DELETE`) require `X-Requested-With: ThreatFusion`, enforced in `enforce_api_security()` (`403` if missing).
   - `Access-Control-Allow-Credentials: true` is emitted **only** for explicitly allowlisted origins (never wildcard `*`).
   - Cross-origin or remote plain `http://` `VITE_API_BASE_URL` targets are rejected by `isTrustedApiBaseUrl()` before any credential header is attached.
4. **Socket.IO / WebSocket Authentication:**
   - `frontend/src/pages/LiveSocPage.jsx` connects with `withCredentials: true`, sending the `HttpOnly` session cookie on the `/socket.io/` handshake.
   - `@socketio.on("connect")` (`integration/monitoring/websocket_manager.py`) validates `evaluate_request_auth()`, rejecting unauthenticated or invalid-credential WebSocket clients (`False`).
5. **Extension & Programmatic Clients:**
   - The Chrome MV3 extension (`chrome_extension/services/api_client.js`) and headless API callers continue authenticating directly with `X-API-Key` / `Authorization: Bearer <key>` over HTTPS (or `http://127.0.0.1|localhost`), scoped by `THREATFUSION_ALLOWED_EXTENSION_IDS`.

## 3. Environment Variables Reference

- `THREATFUSION_API_KEY` — Required in `THREATFUSION_ENV=production` (`>= 16` chars, non-placeholder). Never prefix with `VITE_`.
- `THREATFUSION_SESSION_SECRET` — Optional stable secret for multi-worker or restart-persistent session cookies (defaults to process CSPRNG key).
- `THREATFUSION_SESSION_TTL_SEC` — Session lifetime in seconds (clamped `300..86400`, default `28800`).
- `THREATFUSION_CORS_ORIGINS` — Explicit allowed web origins (e.g. `https://soc.example.com`).
- `THREATFUSION_ALLOWED_EXTENSION_IDS` — Comma-separated extension IDs permitted for CORS.
