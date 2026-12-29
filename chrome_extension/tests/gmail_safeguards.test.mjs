import test from 'node:test';
import assert from 'node:assert/strict';

import {
  isLoopbackHost,
  isProtectedFromManualBlock,
  isProtectedGoogleExactUrl,
  isStaleProtectedMlRule,
} from '../services/origin_safeguards.js';

function createChromeMock({ storageData = {}, dynamicRules = [] } = {}) {
  const store = JSON.parse(JSON.stringify(storageData));
  let rules = JSON.parse(JSON.stringify(dynamicRules));
  const clone = (v) => JSON.parse(JSON.stringify(v));

  globalThis.chrome = {
    runtime: {
      getURL: (rel) => `chrome-extension://mcllamlfagbefoolaljhajgoogbnnljd/${rel.replace(/^\/+/, '')}`,
    },
    storage: {
      local: {
        async get(key) {
          if (typeof key === 'string') {
            return key in store ? { [key]: clone(store[key]) } : {};
          }
          return clone(store);
        },
        async set(obj) {
          Object.assign(store, clone(obj));
        },
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() {
        return clone(rules);
      },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] } = {}) {
        const rem = new Set(removeRuleIds);
        rules = rules.filter((r) => !rem.has(r.id));
        for (const r of addRules) {
          rules.push(clone(r));
        }
      },
    },
  };

  return {
    getRules: () => clone(rules),
    getStore: () => clone(store),
  };
}

test('exact-origin safeguards protect official HTTPS Google/Gmail and loopback only', () => {
  assert.equal(isProtectedGoogleExactUrl('https://mail.google.com/mail/u/0/'), true);
  assert.equal(isProtectedGoogleExactUrl('https://accounts.google.com/ServiceLogin?service=mail'), true);
  assert.equal(isProtectedGoogleExactUrl('https://gmail.com/'), true);
  assert.equal(isProtectedGoogleExactUrl('https://www.google.com/gmail/'), true);
  assert.equal(isProtectedGoogleExactUrl('https://ssl.gstatic.com/ui/v1/icons/mail.png'), true);
  assert.equal(isProtectedGoogleExactUrl('https://oauth2.googleapis.com/token'), true);
  assert.equal(isProtectedGoogleExactUrl('https://workspace.google.com/intl/en-US/gmail/'), true);

  // Must NOT be exempted
  assert.equal(isProtectedGoogleExactUrl('http://mail.google.com/mail/u/0/'), false);
  assert.equal(isProtectedGoogleExactUrl('https://sites.google.com/view/fake-login'), false);
  assert.equal(isProtectedGoogleExactUrl('https://docs.google.com/document/d/fake'), false);
  assert.equal(isProtectedGoogleExactUrl('https://storage.googleapis.com/phish/login.html'), false);
  assert.equal(isProtectedGoogleExactUrl('https://google-verify-login.example/signin'), false);
  assert.equal(isProtectedGoogleExactUrl('https://mail.google.com.evil.example/'), false);

  assert.equal(isLoopbackHost('localhost'), true);
  assert.equal(isLoopbackHost('127.0.0.1'), true);
  assert.equal(isLoopbackHost('::1'), true);
  assert.equal(isLoopbackHost('[::1]'), true);
  assert.equal(isLoopbackHost('evil.example'), false);

  assert.equal(isProtectedFromManualBlock('http://localhost:5173/').protected, true);
  assert.equal(isProtectedFromManualBlock('https://mail.google.com/mail/u/0/').protected, true);
  assert.equal(isProtectedFromManualBlock('https://sites.google.com/view/fake-login').protected, false);
  assert.equal(isProtectedFromManualBlock('https://evil-phish.example/login').protected, false);
});

test('syncDnrRules prunes stale Gmail/localhost rules while preserving unrelated custom and ML rules', async () => {
  const mock = createChromeMock({
    storageData: {
      tf_settings: {
        protectionEnabled: true,
        strictMode: false,
        blockMaliciousLinks: true,
      },
      tf_custom_blocklist: ['hitv.app', 'mail.google.com', 'castleapp.com'],
    },
    dynamicRules: [
      {
        id: 10001,
        priority: 100,
        action: { type: 'redirect', redirect: { url: 'chrome-extension://ext/warning/warning.html' } },
        condition: { urlFilter: '||mail.google.com^', requestDomains: ['mail.google.com'], resourceTypes: ['main_frame'] },
      },
      {
        id: 30001,
        priority: 50,
        action: { type: 'redirect', redirect: { url: 'chrome-extension://ext/warning/warning.html' } },
        condition: { urlFilter: 'https://accounts.google.com/signin/v2/identifier', resourceTypes: ['main_frame'] },
      },
      {
        id: 30002,
        priority: 50,
        action: { type: 'redirect', redirect: { url: 'chrome-extension://ext/warning/warning.html' } },
        condition: { urlFilter: 'http://192.168.1.20/paypal-login/verify', resourceTypes: ['main_frame'] },
      },
      {
        id: 30003,
        priority: 50,
        action: { type: 'redirect', redirect: { url: 'chrome-extension://ext/warning/warning.html' } },
        condition: { urlFilter: 'https://sites.google.com/view/fake-login', resourceTypes: ['main_frame'] },
      },
    ],
  });

  const ruleManager = await import('../background/rule_manager.js');
  const status = await ruleManager.syncDnrRules({ reason: 'test_prune_protected' });
  assert.equal(status.ok, true);
  assert.deepEqual(status.customDomains, ['hitv.app', 'castleapp.com']);
  assert.ok(status.prunedProtectedOrigins.includes('mail.google.com'));
  assert.ok(status.prunedRuleIds.includes(10001));
  assert.ok(status.prunedRuleIds.includes(30001));

  const remaining = mock.getRules();
  // Unrelated custom rules (hitv.app, castleapp.com) remain active
  assert.equal(
    remaining.filter((r) => (r?.condition?.requestDomains || []).includes('hitv.app')).length,
    1
  );
  assert.equal(
    remaining.filter((r) => (r?.condition?.requestDomains || []).includes('castleapp.com')).length,
    1
  );
  // Stale Gmail/Google Auth rules are gone
  assert.equal(remaining.some((r) => r.id === 10001 || r.id === 30001), false);
  // Real phishing ML rule & sites.google.com ML rule are preserved!
  assert.equal(remaining.some((r) => r.id === 30002), true);
  assert.equal(remaining.some((r) => r.id === 30003), true);

  // Refuses to install new ML rule for Gmail / accounts.google.com / localhost
  assert.equal(await ruleManager.installDynamicBlockRule('https://mail.google.com/mail/u/0/', { prediction: 'PHISHING', risk_score: 99 }), null);
  assert.equal(await ruleManager.installDynamicBlockRule('https://accounts.google.com/ServiceLogin', { prediction: 'PHISHING', risk_score: 99 }), null);
  assert.equal(await ruleManager.installDynamicBlockRule('http://localhost:5173/', { prediction: 'PHISHING', risk_score: 99 }), null);

  // Still installs ML rule for genuine phishing & Google Safe Browsing confirmed override
  const phishId = await ruleManager.installDynamicBlockRule('http://192.168.1.99/apple-verify/login', {
    prediction: 'PHISHING',
    risk_score: 99,
  });
  assert.ok(phishId >= 30000 && phishId <= 39999);

  const gsbId = await ruleManager.installDynamicBlockRule('https://mail.google.com/phish-gsb-test', {
    prediction: 'PHISHING',
    risk_score: 95,
    model_version: 'google_safe_browsing_v5',
    threat_intelligence: { source: 'google_safe_browsing_v5', matched: true },
  });
  assert.ok(gsbId >= 30000 && gsbId <= 39999);
});

test('isStaleProtectedMlRule matches only exact HTTPS official Google/Gmail and loopback filters', () => {
  assert.equal(isStaleProtectedMlRule({ condition: { urlFilter: 'https://mail.google.com/mail/u/0/' } }), true);
  assert.equal(isStaleProtectedMlRule({ condition: { urlFilter: 'http://localhost:5173/' } }), true);
  assert.equal(isStaleProtectedMlRule({ condition: { urlFilter: 'https://sites.google.com/view/phish' } }), false);
  assert.equal(isStaleProtectedMlRule({ condition: { urlFilter: 'https://google-verify.example/login' } }), false);
});
