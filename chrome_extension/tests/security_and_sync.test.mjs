import test from 'node:test';
import assert from 'node:assert/strict';

import {
  authorizeAndValidateMessage,
  PRIVILEGED_MESSAGE_TYPES,
} from '../services/message_security.js';
import { validateBackendUrl } from '../services/domain_utils.js';

const EXT_ID = 'mcllamlfagbefoolaljhajgoogbnnljd';
const DASHBOARD_SENDER = {
  id: EXT_ID,
  frameId: 0,
  tab: { id: 10, url: `chrome-extension://${EXT_ID}/dashboard/dashboard.html` },
  url: `chrome-extension://${EXT_ID}/dashboard/dashboard.html`,
  origin: `chrome-extension://${EXT_ID}`,
};
const POPUP_SENDER = {
  id: EXT_ID,
  url: `chrome-extension://${EXT_ID}/popup/popup.html`,
  origin: `chrome-extension://${EXT_ID}`,
};
const IFRAMED_WARNING_SENDER = {
  id: EXT_ID,
  frameId: 5,
  tab: { id: 44, url: 'https://evil.example/embed' },
  url: `chrome-extension://${EXT_ID}/warning/warning.html`,
};
const CONTENT_SCRIPT_SENDER = {
  id: EXT_ID,
  tab: { id: 42, url: 'https://untrusted-site.example/page' },
  url: 'https://untrusted-site.example/page',
};
const GMAIL_CONTENT_SENDER = {
  id: EXT_ID,
  tab: { id: 43, url: 'https://mail.google.com/mail/u/0/#inbox' },
  url: 'https://mail.google.com/mail/u/0/#inbox',
};
const FOREIGN_EXT_SENDER = {
  id: 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz',
  url: 'chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/evil.html',
};

test('rejects all privileged blocklist/DNR messages from content scripts and foreign extensions', () => {
  for (const msgType of PRIVILEGED_MESSAGE_TYPES) {
    const payload =
      msgType === 'TF_ADD_BLOCKED_DOMAIN' || msgType === 'TF_REMOVE_BLOCKED_DOMAIN'
        ? { type: msgType, domain: 'hitv.app' }
        : msgType === 'TF_SET_BLOCKLIST'
        ? { type: msgType, domains: ['hitv.app'] }
        : msgType === 'TF_TEST_DNR_MATCH' || msgType === 'TF_REPORT_FP'
        ? { type: msgType, url: 'https://hitv.app/' }
        : { type: msgType };

    const fromContent = authorizeAndValidateMessage(payload, CONTENT_SCRIPT_SENDER, EXT_ID);
    assert.equal(fromContent.ok, false, `Content script must NOT be allowed to call ${msgType}`);
    assert.equal(fromContent.code, 'FORBIDDEN_PRIVILEGED_ACTION');

    const fromForeign = authorizeAndValidateMessage(payload, FOREIGN_EXT_SENDER, EXT_ID);
    assert.equal(fromForeign.ok, false, `Foreign extension must NOT be allowed to call ${msgType}`);
    assert.equal(fromForeign.code, 'FORBIDDEN_SENDER');

    const fromIframedWarning = authorizeAndValidateMessage(payload, IFRAMED_WARNING_SENDER, EXT_ID);
    assert.equal(fromIframedWarning.ok, false, `Iframed warning page must NOT be allowed to call ${msgType}`);
    assert.equal(fromIframedWarning.code, 'FORBIDDEN_PRIVILEGED_ACTION');
  }
});

test('allows trusted extension pages to invoke privileged actions with valid payloads', () => {
  const addRes = authorizeAndValidateMessage(
    { type: 'TF_ADD_BLOCKED_DOMAIN', domain: 'netmirror.app' },
    DASHBOARD_SENDER,
    EXT_ID
  );
  assert.equal(addRes.ok, true);
  assert.equal(addRes.sanitized.domain, 'netmirror.app');

  const syncRes = authorizeAndValidateMessage(
    { type: 'TF_SYNC_DNR_RULES', reason: 'popup_strict_toggle' },
    POPUP_SENDER,
    EXT_ID
  );
  assert.equal(syncRes.ok, true);
  assert.equal(syncRes.sanitized.reason, 'popup_strict_toggle');
});

test('rejects malformed payloads and unknown message types', () => {
  assert.equal(authorizeAndValidateMessage(null, DASHBOARD_SENDER, EXT_ID).ok, false);
  assert.equal(authorizeAndValidateMessage([], DASHBOARD_SENDER, EXT_ID).ok, false);
  assert.equal(authorizeAndValidateMessage({ type: '' }, DASHBOARD_SENDER, EXT_ID).ok, false);
  assert.equal(
    authorizeAndValidateMessage({ type: 'TF_ADD_BLOCKED_DOMAIN', domain: '' }, DASHBOARD_SENDER, EXT_ID).ok,
    false
  );
  assert.equal(
    authorizeAndValidateMessage({ type: 'TF_ADD_BLOCKED_DOMAIN', domain: 12345 }, DASHBOARD_SENDER, EXT_ID).ok,
    false
  );
  assert.equal(
    authorizeAndValidateMessage({ type: 'TF_SET_BLOCKLIST', domains: ['ok.com', 99] }, DASHBOARD_SENDER, EXT_ID).ok,
    false
  );
  assert.equal(
    authorizeAndValidateMessage({ type: 'TF_GET_TAB_STATUS', tabId: -1 }, POPUP_SENDER, EXT_ID).ok,
    false
  );
  assert.equal(
    authorizeAndValidateMessage({ type: 'TF_UNKNOWN_CMD' }, DASHBOARD_SENDER, EXT_ID).code,
    'UNKNOWN_MESSAGE_TYPE'
  );
});

test('content script TF_SCAN_URL cannot spoof tabId and TF_SCAN_EMAIL is restricted to Gmail', () => {
  const urlScan = authorizeAndValidateMessage(
    { type: 'TF_SCAN_URL', url: 'https://example.com', tabId: 9999, actionType: 'evil_spoof' },
    CONTENT_SCRIPT_SENDER,
    EXT_ID
  );
  assert.equal(urlScan.ok, true);
  assert.equal(urlScan.sanitized.tabId, 42); // Forced to sender.tab.id
  assert.equal(urlScan.sanitized.actionType, 'link_click'); // Coerced to safe default

  const emailFromRandomSite = authorizeAndValidateMessage(
    { type: 'TF_SCAN_EMAIL', subject: 'hi', body: 'test', links: [] },
    CONTENT_SCRIPT_SENDER,
    EXT_ID
  );
  assert.equal(emailFromRandomSite.ok, false);
  assert.equal(emailFromRandomSite.code, 'FORBIDDEN_SENDER');

  const emailFromGmail = authorizeAndValidateMessage(
    { type: 'TF_SCAN_EMAIL', subject: 'Verify', body: 'Body', links: ['https://example.com'] },
    GMAIL_CONTENT_SENDER,
    EXT_ID
  );
  assert.equal(emailFromGmail.ok, true);
});

test('validateBackendUrl permits HTTP only on loopback and requires HTTPS for remote hosts', () => {
  assert.equal(validateBackendUrl('http://127.0.0.1:5000').ok, true);
  assert.equal(validateBackendUrl('http://localhost:5000/').url, 'http://localhost:5000');
  assert.equal(validateBackendUrl('https://soc.example.com:8443/').ok, true);

  const remoteHttp = validateBackendUrl('http://soc.example.com:5000');
  assert.equal(remoteHttp.ok, false);
  assert.match(remoteHttp.error, /HTTPS/);

  assert.equal(validateBackendUrl('javascript:alert(1)').ok, false);
  assert.equal(validateBackendUrl('').ok, false);
});

test('rejects oversized inputs across domain, URL, email body, links, and blocklist payloads', () => {
  assert.equal(
    authorizeAndValidateMessage(
      { type: 'TF_ADD_BLOCKED_DOMAIN', domain: 'a'.repeat(513) },
      DASHBOARD_SENDER,
      EXT_ID
    ).ok,
    false
  );
  assert.equal(
    authorizeAndValidateMessage(
      { type: 'TF_SCAN_URL', url: `https://example.com/${'x'.repeat(2040)}` },
      CONTENT_SCRIPT_SENDER,
      EXT_ID
    ).ok,
    false
  );
  assert.equal(
    authorizeAndValidateMessage(
      { type: 'TF_SET_BLOCKLIST', domains: new Array(5001).fill('example.com') },
      DASHBOARD_SENDER,
      EXT_ID
    ).ok,
    false
  );
  assert.equal(
    authorizeAndValidateMessage(
      { type: 'TF_SCAN_EMAIL', subject: 'hi', body: 'ok', links: new Array(201).fill('https://example.com') },
      GMAIL_CONTENT_SENDER,
      EXT_ID
    ).ok,
    false
  );
  const longEmail = authorizeAndValidateMessage(
    { type: 'TF_SCAN_EMAIL', subject: 's'.repeat(1200), body: 'b'.repeat(60000), links: [] },
    GMAIL_CONTENT_SENDER,
    EXT_ID
  );
  assert.equal(longEmail.ok, true);
  assert.equal(longEmail.sanitized.subject.length, 1000);
  assert.equal(longEmail.sanitized.body.length, 50000);
});

test('api_client never invokes fetch or sends X-API-Key to remote HTTP backendUrl', async () => {
  let fetchCalled = false;
  const origFetch = globalThis.fetch;
  const origChrome = globalThis.chrome;

  globalThis.fetch = async () => {
    fetchCalled = true;
    throw new Error('fetch should not have been called');
  };
  globalThis.chrome = {
    storage: {
      local: {
        async get() {
          return {
            tf_settings: {
              backendUrl: 'http://remote-soc.example.com:5000',
              apiKey: 'secret-api-key-123456',
            },
          };
        },
      },
    },
  };

  try {
    const { checkBackendHealth } = await import('../services/api_client.js');
    await assert.rejects(() => checkBackendHealth(), /HTTPS/);
    assert.equal(fetchCalled, false);
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
  }
});

test('forceRescan is allowed for trusted popup/extension pages and stripped for content scripts', () => {
  const popupMsg = authorizeAndValidateMessage(
    { type: 'TF_SCAN_URL', url: 'https://example.com/', tabId: 5, forceRescan: true, actionType: 'popup_rescan' },
    POPUP_SENDER,
    EXT_ID
  );
  assert.equal(popupMsg.ok, true);
  assert.equal(popupMsg.sanitized.forceRescan, true);

  const contentMsg = authorizeAndValidateMessage(
    { type: 'TF_SCAN_URL', url: 'https://example.com/', forceRescan: true, actionType: 'link_click' },
    CONTENT_SCRIPT_SENDER,
    EXT_ID
  );
  assert.equal(contentMsg.ok, true);
  assert.equal(contentMsg.sanitized.forceRescan, false);
});

test('validateBackendUrl strips trailing /api and api_client surfaces endpoint details on HTTP 404', async () => {
  assert.equal(validateBackendUrl('http://127.0.0.1:5000/api').url, 'http://127.0.0.1:5000');
  assert.equal(validateBackendUrl('http://127.0.0.1:5000/api/').url, 'http://127.0.0.1:5000');

  const origFetch = globalThis.fetch;
  const origChrome = globalThis.chrome;
  let calledUrl = null;

  globalThis.chrome = {
    storage: {
      local: {
        async get() {
          return { tf_settings: { backendUrl: 'http://127.0.0.1:5000/api' } };
        },
      },
    },
  };
  globalThis.fetch = async (url) => {
    calledUrl = url;
    return {
      ok: false,
      status: 404,
      async json() {
        return {};
      },
    };
  };

  try {
    const { scanUrlBackend } = await import('../services/api_client.js');
    await assert.rejects(
      () => scanUrlBackend('https://hitv.com/'),
      (err) => err.status === 404 && /POST http:\/\/127\.0\.0\.1:5000\/api\/url\/scan/.test(err.message)
    );
    assert.equal(calledUrl, 'http://127.0.0.1:5000/api/url/scan');
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
  }
});
