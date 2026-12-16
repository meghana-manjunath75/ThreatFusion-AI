# ThreatFusion AI — Chrome Web Store Submission Preparation Package

> **Status:** Submission artifacts prepared and locally verified against `dist/threatfusion-extension-v1.0.0.zip`. External Chrome Web Store developer account upload and Google review approval have **not** been executed in this repository environment.

---

## 1. Release Package Verification

- **Artifact:** `dist/threatfusion-extension-v1.0.0.zip` (built via `python scripts/package_extension.py`)
- **Manifest Version:** Manifest V3 (`manifest_version: 3`, version `1.0.0`)
- **Excluded Development Files:** `tests/`, `README.md`, `.env*`, secrets, and temporary files are excluded automatically by `scripts/package_extension.py` (`27` packaged runtime files).

---

## 2. Chrome Web Store Reviewer Justification Form (Copy-Ready)

- **Single Purpose Description:**
  > ThreatFusion AI protects users from phishing URLs, phishing emails in Gmail, and user-configured or restricted domains through deterministic Chrome `declarativeNetRequest` blocking and explainable ThreatFusion AI risk inspection.

- **Permission Justifications:**
  - **`declarativeNetRequest` & `declarativeNetRequestFeedback`:** Installs, reconciles, and verifies dynamic/session blocking rules for user-configured custom domains and government restriction entries offline, even when the ThreatFusion backend is unreachable.
  - **`storage`:** Stores user preferences (protection toggle, Strict Mode, Gmail scan opt-in, custom blocklist, temporary bypass TTLs) locally in `chrome.storage.local`.
  - **`tabs` & `webNavigation`:** Reads active navigation events (`onBeforeNavigate`) to evaluate URL risk before navigation completes and route blocked sites to the extension warning page (`warning/warning.html`).
  - **`alarms`:** Runs scheduled DNR state reconciliation and temporary-allow expiration cleanup across MV3 service worker sleep/wake cycles.
  - **`host_permissions` (`http://*/*`, `https://*/*`):** Strictly required because Chrome MV3 `declarativeNetRequest` `redirect` rules targeting arbitrary user-supplied blocklist domains (`hitv.app`, `castleapp.com`, user-added domains) require host permissions matching intercepted origins to redirect to `chrome-extension://<id>/warning/warning.html`, and on-demand Gmail/page threat scanning operates across arbitrary visited links.

- **Privacy & Limited Use Disclosures:**
  - **Authentication & Credentials:** Optional user-supplied backend URL (HTTPS required for non-localhost hosts) and `X-API-Key` are entered locally by the user and never transmitted over non-HTTPS remote endpoints.
  - **Email Privacy:** Gmail content scanning is explicit opt-in (`emailScanConsent`), and raw email bodies are never stored persistently.
  - **No Sale or Advertising Use:** Telemetry (when opted in) communicates only with the user's configured ThreatFusion SOC backend.

---

## 3. Manual Developer `Load unpacked` Installation (Separate from Store Release)

Manual `Load unpacked` is documented separately in `docs/CHROME_WEB_STORE_JUSTIFICATION.md` Section 3C for local developer / isolated pilot inspection and requires interactive desktop UI confirmation of Chrome's native folder picker dialog.
