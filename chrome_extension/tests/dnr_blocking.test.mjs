import test from 'node:test';
import assert from 'node:assert/strict';

import {
  assessMlBlockingDecision,
  buildCustomBlockDnrRules,
  findMatchingBlockedDomain,
  isHostnameBlockedByDomain,
  normalizeDomain,
  normalizeDomainList,
} from '../services/domain_utils.js';

function createChromeMock(initialStorage = {}) {
  const storageData = { ...initialStorage };
  let dynamicRules = [];
  let failAddDomain = null;

  const clone = (v) => JSON.parse(JSON.stringify(v));

  globalThis.chrome = {
    runtime: {
      getURL: (rel) => `chrome-extension://testext/${rel.replace(/^\/+/, '')}`,
    },
    storage: {
      local: {
        async get(key) {
          if (typeof key === 'string') {
            return key in storageData ? { [key]: clone(storageData[key]) } : {};
          }
          return clone(storageData);
        },
        async set(obj) {
          Object.assign(storageData, clone(obj));
        },
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() {
        return clone(dynamicRules);
      },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] } = {}) {
        if (failAddDomain) {
          for (const r of addRules) {
            if ((r?.condition?.requestDomains || []).includes(failAddDomain)) {
              throw new Error(`Simulated DNR install failure for ${failAddDomain}`);
            }
          }
        }
        const removeSet = new Set(removeRuleIds);
        dynamicRules = dynamicRules.filter((r) => !removeSet.has(r.id));
        const existingIds = new Set(dynamicRules.map((r) => r.id));
        for (const r of addRules) {
          if (existingIds.has(r.id)) {
            throw new Error(`Duplicate rule ID: ${r.id}`);
          }
          // Simulate Chrome adding default case-insensitivity field
          dynamicRules.push({
            ...clone(r),
            condition: {
              isUrlFilterCaseSensitive: false,
              ...clone(r.condition),
            },
          });
          existingIds.add(r.id);
        }
      },
    },
  };

  return {
    storageData,
    getRules: () => clone(dynamicRules),
    setLegacyRules: (rules) => {
      dynamicRules = clone(rules);
    },
    setFailDomain: (d) => {
      failAddDomain = d;
    },
  };
}

test('normalizeDomain normalizes URLs, wildcards, ports, and rejects invalid/local hosts', () => {
  assert.equal(normalizeDomain('hitv.app'), 'hitv.app');
  assert.equal(normalizeDomain('  HTTPS://WWW.CASTLEAPP.COM:8443/download?x=1#top '), 'castleapp.com');
  assert.equal(normalizeDomain('*.netmirror.app'), 'netmirror.app');
  assert.equal(normalizeDomain('.sub.netmirror.com/'), 'sub.netmirror.com');
  assert.equal(normalizeDomain('localhost'), null);
  assert.equal(normalizeDomain('127.0.0.1'), null);
  assert.equal(normalizeDomain('chrome://extensions'), null);
  assert.equal(normalizeDomain('not a domain'), null);
  assert.equal(normalizeDomain(''), null);

  const list = normalizeDomainList(['hitv.app', 'https://www.hitv.app/watch', 'castleapp.com', 'bad host']);
  assert.deepEqual(list.domains, ['hitv.app', 'castleapp.com']);
  assert.deepEqual(list.invalid, ['bad host']);
});

test('domain matching handles exact, subdomain, HTTP/HTTPS, query params, and rejects lookalikes', () => {
  assert.equal(isHostnameBlockedByDomain('hitv.app', 'hitv.app'), true);
  assert.equal(isHostnameBlockedByDomain('www.hitv.app', 'hitv.app'), true);
  assert.equal(isHostnameBlockedByDomain('cdn.api.hitv.app', 'hitv.app'), true);
  assert.equal(isHostnameBlockedByDomain('nothitv.app', 'hitv.app'), false);
  assert.equal(isHostnameBlockedByDomain('hitv.app.evil.com', 'hitv.app'), false);

  const blocklist = ['hitv.app', 'castleapp.com'];
  assert.equal(findMatchingBlockedDomain('http://hitv.app/live?id=2', blocklist), 'hitv.app');
  assert.equal(findMatchingBlockedDomain('https://sub.castleapp.com/apk?v=9', blocklist), 'castleapp.com');
  assert.equal(findMatchingBlockedDomain('https://www.google.com/search?q=hitv.app', blocklist), null);
  assert.equal(findMatchingBlockedDomain('https://hitv.com/', blocklist), null);
  assert.equal(findMatchingBlockedDomain('https://nothitv.app/', blocklist), null);
  assert.equal(findMatchingBlockedDomain('https://hitv.app.attacker.com/', blocklist), null);
});

test('assessMlBlockingDecision keeps legitimate sites accessible even in Strict Mode', () => {
  const strict = { strictMode: true };
  const normal = { strictMode: false };

  // Simulated ML false-positives due to sensitive_brand_count or http:// root
  for (const url of [
    'https://google.com/',
    'https://www.google.com/search?q=test',
    'https://microsoft.com/',
    'https://www.microsoft.com/en-us/',
    'https://accounts.google.com/',
    'https://login.microsoftonline.com/',
    'https://github.com/login',
    'http://youtube.com/',
    'https://www.youtube.com/watch?v=123',
  ]) {
    const res = assessMlBlockingDecision(
      url,
      { prediction: 'PHISHING', risk_score: 98.0 },
      strict
    );
    assert.equal(res.shouldBlock, false, `Expected legitimate URL ${url} not to be blocked in Strict Mode`);
  }

  // Genuine multi-indicator phishing URLs MUST be blocked in both Normal and Strict Mode
  for (const phishUrl of [
    'http://192.168.1.20/paypal-login-verify/account.php',
    'http://verify-account-login.tk/signin',
    'https://paypal-secure-verify.xyz/login',
  ]) {
    assert.equal(
      assessMlBlockingDecision(phishUrl, { prediction: 'PHISHING', risk_score: 95.0 }, normal).shouldBlock,
      true
    );
    assert.equal(
      assessMlBlockingDecision(phishUrl, { prediction: 'PHISHING', risk_score: 95.0 }, strict).shouldBlock,
      true
    );
  }
});

test('buildCustomBlockDnrRules assigns unique IDs and adds subresource rules in Strict Mode', () => {
  const normalBuilt = buildCustomBlockDnrRules(['hitv.app', 'castleapp.com'], {
    getUrlFn: (p) => `chrome-extension://ext/${p}`,
    strictMode: false,
  });
  assert.equal(normalBuilt.rules.length, 2);
  assert.equal(new Set(normalBuilt.rules.map((r) => r.id)).size, 2);
  assert.deepEqual(normalBuilt.rules[0].condition.requestDomains, ['hitv.app']);
  assert.equal(normalBuilt.rules[0].condition.urlFilter, '||hitv.app^');

  const strictBuilt = buildCustomBlockDnrRules(['hitv.app', 'castleapp.com'], {
    getUrlFn: (p) => `chrome-extension://ext/${p}`,
    strictMode: true,
  });
  assert.equal(strictBuilt.rules.length, 4);
  assert.equal(new Set(strictBuilt.rules.map((r) => r.id)).size, 4);
});

test('rule_manager authoritative DNR lifecycle: sync, add, remove, strict, disable/enable, clear ML, failure reporting', async () => {
  const mock = createChromeMock();
  // Seed a legacy rule (1055) to verify stale rule cleanup
  mock.setLegacyRules([
    {
      id: 1055,
      priority: 1,
      action: { type: 'redirect', redirect: { url: 'chrome-extension://testext/warning/warning.html' } },
      condition: { urlFilter: 'https://stale.example/', resourceTypes: ['main_frame'] },
    },
  ]);

  const storage = await import('../services/storage_service.js');
  const ruleManager = await import('../background/rule_manager.js');

  // 1. Initial sync seeds default blocklist (hitv.app, castleapp.com) and removes legacy rule 1055
  let status = await ruleManager.syncDnrRules({ reason: 'test_init' });
  assert.equal(status.ok, true);
  assert.equal(status.customRuleCount, 2);
  assert.deepEqual(status.customDomains, ['hitv.app', 'castleapp.com']);
  assert.equal(mock.getRules().some((r) => r.id === 1055), false);

  // 2. Add NetMirror domain
  const added = await storage.addCustomBlockedDomain('https://netmirror.app/home');
  assert.equal(added.ok, true);
  assert.equal(added.domain, 'netmirror.app');
  status = await ruleManager.syncDnrRules({ reason: 'test_add_netmirror' });
  assert.equal(status.ok, true);
  assert.equal(status.customRuleCount, 3);

  // 3. Install ML rule and verify clearMlDynamicRules preserves custom blocklist rules
  const mlId = await ruleManager.installDynamicBlockRule('http://192.168.1.20/paypal-login-verify/account.php', {
    prediction: 'PHISHING',
    risk_score: 100,
  });
  assert.ok(mlId >= 30000 && mlId <= 39999);
  assert.equal(mock.getRules().length, 4);

  const clearedRes = await ruleManager.clearMlDynamicRules();
  assert.equal(clearedRes.cleared, 1);
  assert.equal(clearedRes.syncStatus.customRuleCount, 3);
  assert.equal(clearedRes.syncStatus.mlRuleCount, 0);

  // 4. Enable Strict Mode -> 2 rules per custom domain = 6 rules
  await storage.saveSettings({ strictMode: true });
  status = await ruleManager.syncDnrRules({ reason: 'test_strict_on' });
  assert.equal(status.ok, true);
  assert.equal(status.customRuleCount, 6);

  // 5. Disable protection -> 0 active DNR rules, blocklist still preserved in storage
  await storage.saveSettings({ protectionEnabled: false });
  status = await ruleManager.syncDnrRules({ reason: 'test_disable_protection' });
  assert.equal(status.ok, true);
  assert.equal(status.totalRuleCount, 0);
  assert.deepEqual(await storage.getCustomBlocklist(), ['hitv.app', 'castleapp.com', 'netmirror.app']);

  // 6. Re-enable protection & disable Strict Mode -> 3 active rules restored
  await storage.saveSettings({ protectionEnabled: true, strictMode: false });
  status = await ruleManager.syncDnrRules({ reason: 'test_reenable_protection' });
  assert.equal(status.ok, true);
  assert.equal(status.customRuleCount, 3);

  // 7. Remove netmirror.app -> 2 active rules remain
  await storage.removeCustomBlockedDomain('netmirror.app');
  status = await ruleManager.syncDnrRules({ reason: 'test_remove' });
  assert.equal(status.ok, true);
  assert.equal(status.customRuleCount, 2);
  assert.deepEqual(status.customDomains, ['hitv.app', 'castleapp.com']);

  // 8. Failure reporting when DNR installation fails for a domain
  await storage.addCustomBlockedDomain('failtest.example');
  mock.setFailDomain('failtest.example');
  status = await ruleManager.syncDnrRules({ reason: 'test_failure' });
  assert.equal(status.ok, false);
  assert.ok(status.failedDomains.includes('failtest.example'));
  assert.ok(status.errors.length >= 1);
  // Existing valid rules (hitv.app, castleapp.com) remain installed despite partial failure!
  assert.equal(status.customRuleCount, 2);
});

test('analyzeUrlWithCache bypasses tf_url_cache and hits /api/url/verify when forceRescan=true', async () => {
  const store = {
    tf_settings: { backendUrl: 'http://127.0.0.1:5000', cacheTtlMinutes: 30, strictMode: true },
    tf_custom_blocklist: ['hitv.app', 'castleapp.com'],
    tf_url_cache: {},
  };
  const calls = [];
  const origChrome = globalThis.chrome;
  const origFetch = globalThis.fetch;

  globalThis.chrome = {
    storage: {
      local: {
        async get(keys) {
          if (typeof keys === 'string') return { [keys]: store[keys] };
          return { ...store };
        },
        async set(obj) {
          Object.assign(store, obj);
        },
      },
    },
  };
  globalThis.fetch = async (url, init) => {
    calls.push({ url, method: init?.method, body: init?.body });
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          verified: true,
          classification: 'TRUSTED',
          prediction: 'BENIGN',
          risk_score: 12.5,
          block_source: null,
          should_block: false,
          should_warn: false,
          threat_intelligence: { available: true, matched: false, status: 'NO_THREAT_RECORDS' },
          model_version: 'url_v2_lr',
          reasons: ['Safe'],
        };
      },
    };
  };

  try {
    const { analyzeUrlWithCache } = await import('../services/url_analyzer.js');
    const first = await analyzeUrlWithCache('https://example.com/');
    assert.equal(first.fromCache, false);
    assert.equal(first.classification, 'TRUSTED');
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'http://127.0.0.1:5000/api/url/verify');

    const cached = await analyzeUrlWithCache('https://example.com/');
    assert.equal(cached.fromCache, true);
    assert.equal(calls.length, 1);

    const rescanned = await analyzeUrlWithCache('https://example.com/', { forceRescan: true });
    assert.equal(rescanned.fromCache, false);
    assert.equal(rescanned.status, 'SCANNED');
    assert.equal(calls.length, 2);
  } finally {
    globalThis.chrome = origChrome;
    globalThis.fetch = origFetch;
  }
});

test('assessMlBlockingDecision preserves six-state classification and strict mode warning rules', () => {
  const strict = { strictMode: true };

  const trusted = assessMlBlockingDecision(
    'https://github.com/',
    { prediction: 'BENIGN', risk_score: 12.0, confidence: 0.88 },
    strict
  );
  assert.equal(trusted.classification, 'TRUSTED');
  assert.equal(trusted.shouldBlock, false);
  assert.equal(trusted.shouldWarn, false);

  const unverifiedHttp = assessMlBlockingDecision(
    'http://unknown-portal.example/portal',
    { prediction: 'BENIGN', risk_score: 36.0, confidence: 0.64 },
    strict
  );
  assert.equal(unverifiedHttp.classification, 'UNVERIFIED');
  assert.equal(unverifiedHttp.shouldBlock, false);
  assert.equal(unverifiedHttp.shouldWarn, true);

  const suspiciousMl = assessMlBlockingDecision(
    'https://borderline-site.example/info',
    { prediction: 'PHISHING', risk_score: 52.0, confidence: 0.52 },
    strict
  );
  assert.equal(suspiciousMl.classification, 'SUSPICIOUS');
  assert.equal(suspiciousMl.shouldBlock, false);
  assert.equal(suspiciousMl.shouldWarn, true);

  const confirmedMalicious = assessMlBlockingDecision(
    'http://paypal-verify-login.tk/signin',
    { prediction: 'PHISHING', risk_score: 95.0, confidence: 0.95 },
    strict
  );
  assert.equal(confirmedMalicious.classification, 'MALICIOUS');
  assert.equal(confirmedMalicious.shouldBlock, true);
});

test('buildCustomBlockWarningUrl passes MALICIOUS, USER_CONFIGURED_BLOCKLIST, and NOT_SCORED', async () => {
  const { buildCustomBlockWarningUrl } = await import('../services/domain_utils.js');
  const url = buildCustomBlockWarningUrl('hitv.app', (rel) => `chrome-extension://testext/${rel}`);
  const parsed = new URL(url);
  assert.equal(parsed.searchParams.get('classification'), 'MALICIOUS');
  assert.equal(parsed.searchParams.get('block_source'), 'USER_CONFIGURED_BLOCKLIST');
  assert.equal(parsed.searchParams.get('risk_score'), 'NOT_SCORED');
  assert.equal(parsed.searchParams.get('prediction'), 'BLOCKED');
});

test('evaluateUrlForTab never sends raw PHISHING telemetry for UNVERIFIED sites and preserves metadata in ML DNR rules', async () => {
  const telemetryBodies = [];
  const dnrRules = [];
  const store = {
    tf_settings: {
      backendUrl: 'http://127.0.0.1:5000',
      protectionEnabled: true,
      strictMode: true,
      urlScanningEnabled: true,
      blockMaliciousLinks: true,
      telemetryEnabled: true,
      cacheTtlMinutes: 30,
    },
    tf_custom_blocklist: ['hitv.app', 'castleapp.com'],
    tf_url_cache: {},
    tf_scan_history: [],
    tf_blocked_events: [],
    tf_tab_status: {},
  };

  const origChrome = globalThis.chrome;
  const origFetch = globalThis.fetch;
  globalThis.chrome = {
    runtime: { getURL: (rel) => `chrome-extension://testext/${rel}` },
    action: { async setBadgeText() {}, async setBadgeBackgroundColor() {} },
    storage: {
      local: {
        async get(keys) {
          if (typeof keys === 'string') return { [keys]: store[keys] };
          return { ...store };
        },
        async set(obj) {
          Object.assign(store, obj);
        },
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() {
        return dnrRules;
      },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        for (const id of removeRuleIds) {
          const idx = dnrRules.findIndex((r) => r.id === id);
          if (idx >= 0) dnrRules.splice(idx, 1);
        }
        for (const r of addRules) dnrRules.push(r);
      },
    },
  };

  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith('/api/extension/telemetry')) {
      telemetryBodies.push(JSON.parse(init.body));
      return { ok: true, status: 201, async json() { return { status: 'recorded' }; } };
    }
    const reqUrl = JSON.parse(init.body).url;
    if (reqUrl.includes('unverified-probe')) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            verified: true,
            classification: 'UNVERIFIED',
            prediction: 'PHISHING',
            risk_score: 96.4,
            block_source: null,
            should_block: false,
            should_warn: true,
            threat_intelligence: { available: true, matched: false, status: 'NO_THREAT_RECORDS' },
            model_version: 'url_v2_lr',
            reasons: ['Lexical character distribution matches phishing patterns'],
          };
        },
      };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          verified: true,
          classification: 'MALICIOUS',
          prediction: 'PHISHING',
          risk_score: 100.0,
          block_source: 'ML_AND_THREAT_INTEL',
          should_block: true,
          should_warn: false,
          threat_intelligence: { available: true, matched: true, status: 'MATCHED_THREAT' },
          model_version: 'url_v2_lr',
          reasons: ['Confirmed malicious destination'],
        };
      },
    };
  };

  try {
    const { evaluateUrlForTab } = await import('../background/protection_manager.js');
    const unv = await evaluateUrlForTab('https://unverified-probe.org/', 11, { forceRescan: true });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(unv.classification, 'UNVERIFIED');
    assert.equal(unv.isThreat, false);
    assert.equal(telemetryBodies[0].prediction, 'UNVERIFIED');

    const mal = await evaluateUrlForTab('http://192.168.1.20/paypal-login/verify', 12, { forceRescan: true });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(mal.classification, 'MALICIOUS');
    assert.equal(mal.isThreat, true);
    assert.equal(telemetryBodies[1].prediction, 'PHISHING');
    assert.equal(dnrRules.length, 1);
    const redirectParams = new URL(dnrRules[0].action.redirect.url).searchParams;
    assert.equal(redirectParams.get('classification'), 'MALICIOUS');
    assert.equal(redirectParams.get('block_source'), 'ML_AND_THREAT_INTEL');
  } finally {
    globalThis.chrome = origChrome;
    globalThis.fetch = origFetch;
  }
});
