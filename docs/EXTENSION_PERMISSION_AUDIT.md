# Chrome Extension MV3 Permission Audit (`chrome_extension/manifest.json`)

## 1. Current Declared Permissions

- **`permissions`**: `storage`, `tabs`, `webNavigation`, `declarativeNetRequest`
  - *Removed in Phase 3:* `declarativeNetRequestFeedback` (debug/rule-match telemetry permission not required for `updateDynamicRules()`, `getDynamicRules()`, or `redirect` enforcement).
- **`host_permissions`**:
  - `http://127.0.0.1:5000/*`, `http://localhost:5000/*` (local ThreatFusion backend)
  - `http://*/*`, `https://*/*` (required by DNR `redirect` actions and broad link/page inspection)
- **`content_scripts`**:
  - `["http://*/*", "https://*/*"]` → `content/link_scanner.js`, `content/page_scanner.js`
  - `["https://mail.google.com/*"]` → `content/gmail_adapter.js`, `content/email_scanner.js`

---

## 2. Permission Mechanism Comparison

| Mechanism | Host Permissions Needed | Preserves Warning Interstitial (`warning.html`) | Reliable Offline/Background Block | Trade-offs |
| :--- | :--- | :--- | :--- | :--- |
| **DNR `action.type: "redirect"` (Current)** | Active `host_permissions` (`http://*/*`, `https://*/*`) | **Yes** (atomic redirect in Chrome network stack, zero page flash, shows reason & FP reporting) | **Yes** (matches even when backend is offline or SW is asleep) | Triggers Chrome Web Store broad host-permission review (`http://*/*`, `https://*/*`). |
| **DNR `action.type: "block"`** | None beyond `declarativeNetRequest` | **No** (shows generic `ERR_BLOCKED_BY_CLIENT`; adding async `webNavigation.onErrorOccurred` redirect is racy) | **Yes** (network block succeeds, but loses interstitial UI and custom-block explanation) | Weakens UX/triage transparency; also does not reduce permissions unless `link_scanner.js` / `page_scanner.js` content scripts are also removed. |
| **`optional_host_permissions`** | Granted only per-origin via user-gesture prompt | Conditional (fails silently until user grants permission for that origin) | **No** (Chrome silently skips DNR `redirect` rules on unvisited/ungranted custom blocklist domains) | Breaks reliable blocking of user-added domains (e.g., `hitv.app`, `castleapp.com`, `netmirror.app`) before first visit. |
| **Content Scripts (`link_scanner.js`, `page_scanner.js`)** | `matches: ["http://*/*", "https://*/*"]` | Yes (pre-navigation click interception) | Partial (only runs after DOM idle; does not block typed URLs or subresources) | Already requires broad HTTP/HTTPS script matching regardless of DNR action type. |

---

## 3. Audit Decision

1. **Retain `action.type: "redirect"` and `host_permissions` (`http://*/*`, `https://*/*`)** because:
   - Removing broad `host_permissions` breaks DNR `redirect` matching in Chrome MV3 (verified empirically in Chromium: `testMatchOutcome` returned `matchedRules: []` when `*://*/*` was only in `optional_host_permissions`).
   - Switching to `action.type: "block"` degrades usability by removing `warning/warning.html` and does not reduce effective Web Store review surface while `link_scanner.js` / `page_scanner.js` remain enabled on `http://*/*` and `https://*/*`.
2. **Enforce strict runtime hardening to compensate for broad host access:**
   - Removed `declarativeNetRequestFeedback`.
   - Enforced `authorizeAndValidateMessage()` in `service_worker.js` so content scripts cannot invoke any privileged blocklist, DNR, SOC, or settings actions.
   - Enforced `validateBackendUrl()` in `api_client.js` and `dashboard.js` so remote backends require HTTPS.
