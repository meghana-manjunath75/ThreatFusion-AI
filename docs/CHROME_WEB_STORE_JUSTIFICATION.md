# ThreatFusion AI — Chrome Extension Distribution & Permission Justification

## 1. Chrome Web Store Permission Justifications

Every permission declared in `chrome_extension/manifest.json` maps directly to core runtime protection workflows and must be retained without weakening blocking enforcement.

| Permission / Host Permission | Purpose & User-Visible Security Benefit |
| :--- | :--- |
| `declarativeNetRequest` | Installs high-priority deterministic redirect rules for user-added custom blocklist domains and government restriction entries so blocked sites are intercepted reliably before page load—even when the backend or ML engine is offline. |
| `declarativeNetRequestFeedback` | Allows the background service worker and verification checks to inspect active dynamic/session DNR rules and verify synchronization against `chrome.storage.local`. |
| `storage` | Persists the user's custom blocklist, Strict Mode toggle, protection toggle, temporary allow entries, and extension preferences locally across service worker restarts and browser restarts. |
| `tabs` | Queries active tab URLs for popup status display, redirects blocked navigations safely, and monitors tab transitions for pre-navigation phishing inspection. |
| `webNavigation` | Inspects `onBeforeNavigate` events to evaluate URL risk with the six-state engine and apply Strict Mode heuristic gating before untrusted pages render. |
| `alarms` | Runs periodic DNR rule reconciliation and temporary allow-rule expiration cleanup across MV3 service worker sleep/wake cycles. |
| `host_permissions: ["http://*/*", "https://*/*"]` | **Required for DNR `redirect` enforcement and Gmail/web navigation scanning.** Chrome MV3 `declarativeNetRequest` `redirect` rules redirecting a matched origin to `chrome-extension://<id>/warning/warning.html` require host access to the intercepted origins, and URL risk/redirect inspection applies to arbitrary domains users visit or block dynamically. Restricting host permissions to a fixed static list would break blocking on newly added custom domains (e.g., `hitv.app`, `castleapp.com`, user-supplied domains). |

## 2. Why `action.type = "redirect"` Requires Broad Host Permissions

- Custom blocklist rules use `redirect` to `chrome_extension/warning/warning.html` so users see *why* a domain was blocked, can verify rule attribution (`Custom Blocklist` vs `Government Restriction`), and can manage or temporarily bypass an entry from a trusted extension interstitial.
- Replacing `redirect` with `block` prevents displaying the interactive interstitial and removes context-aware user explanation. Broad `http://*/*` and `https://*/*` permissions are therefore strictly required for Chrome Web Store review when preserving the current interstitial UX.

## 3. Distribution Options

### A. Chrome Web Store (Public / Unlisted)
1. Build the verified release archive with `python scripts/package_extension.py`, producing `dist/threatfusion-extension-v1.0.0.zip`.
2. Verify the archive contents and SHA-256 hash prior to upload.
3. Submit the permission justifications above in the Chrome Web Store Developer Dashboard Privacy/Permission form, along with `THREATFUSION_ALLOWED_EXTENSION_IDS` set to the published Extension ID on the backend.

### B. Enterprise Managed Distribution (Google Admin / Windows Registry Policy)
For internal SOC / enterprise pilots without public Chrome Web Store review:
1. Package `chrome_extension/` as a signed `.crx` hosted internally with an update manifest (`updates.xml`) over HTTPS.
2. Deploy Chrome's `ExtensionInstallForcelist` policy pointing to the internal extension ID and update URL.
3. Configure the backend `.env` with `THREATFUSION_ALLOWED_EXTENSION_IDS=<published_or_enterprise_extension_id>` and `THREATFUSION_API_KEY`.

### C. Manual GUI Developer Installation (`Load unpacked`)
1. Extract `dist/threatfusion-extension-v1.0.0.zip` into a persistent local directory (e.g. `C:\ThreatFusion\extension\`).
2. Open Google Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** (native OS folder dialog — requires interactive desktop user confirmation) and select the extracted folder containing `manifest.json`.
5. Confirm the **ThreatFusion AI** card appears enabled with status **Service worker** active and copy its Extension ID into backend `THREATFUSION_ALLOWED_EXTENSION_IDS`.
6. Restart Chrome completely and confirm `chrome://extensions/` still lists the extension enabled, then navigate to `https://hitv.app/` (must redirect to `warning/warning.html`) and `https://www.google.com/` (must load normally).

## 4. Chrome Web Store & Enterprise Release Checklist
- [x] Release archive built cleanly from committed source (`python scripts/package_extension.py`).
- [x] Dev-only test scripts, `.env` secrets, and docs excluded from `dist/threatfusion-extension-v1.0.0.zip` (`27` files).
- [x] Broad `http://*/*` + `https://*/*` + `declarativeNetRequest` redirect behavior documented with justification.
- [x] Warning interstitial (`warning/warning.html`) and Strict Mode regression verified in Chrome 159 via CDP `Extensions.loadUnpacked`.
- [ ] Manual interactive desktop GUI **Load unpacked** confirmation (cannot run headless due to Win32 native folder picker).
- [ ] Chrome Web Store developer submission / enterprise `.crx` signing and `ExtensionInstallForcelist` policy push.
