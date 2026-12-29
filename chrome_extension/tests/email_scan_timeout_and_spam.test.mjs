import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EXT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

class MiniClassList {
  constructor() { this.set = new Set(); }
  add(...ns) { ns.forEach((n) => this.set.add(n)); }
  remove(...ns) { ns.forEach((n) => this.set.delete(n)); }
  contains(n) { return this.set.has(n); }
}

class MiniEl {
  constructor(tag, doc) {
    this.tagName = tag.toUpperCase();
    this.ownerDocument = doc;
    this.nodeType = 1;
    this.children = [];
    this.parentElement = null;
    this.attributes = new Map();
    this.dataset = {};
    this.style = {};
    this.listeners = new Map();
    this.classList = new MiniClassList();
    this._text = '';
    this.id = '';
    this.disabled = false;
    this.title = '';
  }
  set className(v) {
    this.attributes.set('class', String(v));
    this.classList = new MiniClassList();
    String(v).split(/\s+/).filter(Boolean).forEach((c) => this.classList.add(c));
  }
  get className() { return this.attributes.get('class') || ''; }
  set id(v) {
    this._id = String(v);
    if (v) this.attributes.set('id', String(v));
    else this.attributes.delete('id');
  }
  get id() { return this._id || ''; }
  set textContent(v) { this._text = String(v ?? ''); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  get innerText() { return this.textContent; }
  setAttribute(k, v) {
    this.attributes.set(k, String(v));
    if (k === 'id') this._id = String(v);
    if (k === 'class') this.className = String(v);
  }
  getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
  hasAttribute(k) { return this.attributes.has(k); }
  appendChild(c) {
    if (c.parentElement) c.parentElement.removeChild(c);
    c.parentElement = this;
    this.children.push(c);
    return c;
  }
  prepend(c) {
    if (c.parentElement) c.parentElement.removeChild(c);
    c.parentElement = this;
    this.children.unshift(c);
    return c;
  }
  removeChild(c) {
    const i = this.children.indexOf(c);
    if (i >= 0) { this.children.splice(i, 1); c.parentElement = null; }
    return c;
  }
  remove() { if (this.parentElement) this.parentElement.removeChild(this); }
  addEventListener(type, fn, cap = false) {
    const k = `${type}:${Boolean(cap)}`;
    if (!this.listeners.has(k)) this.listeners.set(k, []);
    this.listeners.get(k).push(fn);
  }
  dispatchEvent(ev) {
    ev.target = ev.target || this;
    const chain = [];
    let cur = this;
    while (cur) { chain.unshift(cur); cur = cur.parentElement; }
    if (!chain.includes(this.ownerDocument)) chain.unshift(this.ownerDocument);
    for (const n of chain) {
      if (ev._stopped) break;
      for (const fn of n.listeners.get(`${ev.type}:true`) || []) { fn.call(n, ev); if (ev._stopped) break; }
    }
    if (!ev._stopped && ev.bubbles !== false) {
      for (let i = chain.length - 1; i >= 0; i--) {
        if (ev._stopped) break;
        for (const fn of chain[i].listeners.get(`${ev.type}:false`) || []) { fn.call(chain[i], ev); if (ev._stopped) break; }
      }
    }
    return !ev.defaultPrevented;
  }
  click() { return this.dispatchEvent(new MiniEv('click')); }
  contains(el) {
    let cur = el;
    while (cur) { if (cur === this) return true; cur = cur.parentElement; }
    return false;
  }
  matches(sel) {
    return sel.split(',').some((s) => {
      const part = s.trim();
      if (!part) return false;
      const parts = part.split(/\s+/);
      const matchOne = (el, token) => {
        let rem = token;
        const tag = rem.match(/^([a-zA-Z0-9_-]+)/);
        if (tag) { if (el.tagName !== tag[1].toUpperCase()) return false; rem = rem.slice(tag[1].length); }
        for (const m of rem.matchAll(/#([a-zA-Z0-9_-]+)/g)) {
          if (el.id !== m[1]) return false; rem = rem.replace(m[0], '');
        }
        for (const m of rem.matchAll(/\.([a-zA-Z0-9_-]+)/g)) {
          if (!el.classList.contains(m[1])) return false; rem = rem.replace(m[0], '');
        }
        for (const m of rem.matchAll(/\[([^\]=*~^$]+)(?:([*^$]?=)"([^"]*)")?\]/g)) {
          const act = el.getAttribute(m[1]);
          if (act === null) return false;
          if (m[2] === '=' && act !== m[3]) return false;
          if (m[2] === '*=' && !act.toLowerCase().includes(m[3].toLowerCase())) return false;
        }
        return true;
      };
      if (parts.length > 1) {
        const last = parts.pop();
        if (!matchOne(this, last)) return false;
        let cur = this.parentElement;
        while (parts.length && cur) {
          if (matchOne(cur, parts[parts.length - 1])) parts.pop();
          cur = cur.parentElement;
        }
        return parts.length === 0;
      }
      return matchOne(this, parts[0]);
    });
  }
  closest(sel) {
    let cur = this;
    while (cur && cur !== this.ownerDocument) { if (cur.matches(sel)) return cur; cur = cur.parentElement; }
    return null;
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => { for (const c of n.children || []) { if (c.matches(sel)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

class MiniEv {
  constructor(type, opts = {}) {
    this.type = type;
    this.bubbles = opts.bubbles ?? true;
    this.cancelable = opts.cancelable ?? true;
    this.button = opts.button ?? 0;
    this.key = opts.key || '';
    this.defaultPrevented = false;
    this._stopped = false;
    this.target = null;
  }
  preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
  stopPropagation() { this._stopped = true; }
}

class MiniDoc {
  constructor() {
    this.listeners = new Map();
    this.head = new MiniEl('head', this);
    this.body = new MiniEl('body', this);
    this.activeElement = this.body;
  }
  createElement(t) { return new MiniEl(t, this); }
  getElementById(id) { return this.body.querySelector(`#${id}`) || this.head.querySelector(`#${id}`); }
  querySelector(s) { return this.body.querySelector(s); }
  querySelectorAll(s) { return this.body.querySelectorAll(s); }
  addEventListener(type, fn, cap = false) {
    const k = `${type}:${Boolean(cap)}`;
    if (!this.listeners.has(k)) this.listeners.set(k, []);
    this.listeners.get(k).push(fn);
  }
}

function makeRow(doc, { id, name, email, subject, snippet, links = [] }) {
  const tr = doc.createElement('tr');
  tr.className = 'zA';
  tr.setAttribute('data-legacy-thread-id', id);
  const sTd = doc.createElement('td'); sTd.className = 'yW';
  const sSp = doc.createElement('span'); sSp.setAttribute('email', email); sSp.setAttribute('name', name); sSp.textContent = name;
  sTd.appendChild(sSp);
  const tTd = doc.createElement('td'); tTd.className = 'y6';
  const bSp = doc.createElement('span'); bSp.className = 'bog'; bSp.textContent = subject;
  const sn = doc.createElement('span'); sn.className = 'y2'; sn.textContent = ` - ${snippet}`;
  tTd.appendChild(bSp); tTd.appendChild(sn);
  for (const href of links) {
    const a = doc.createElement('a'); a.setAttribute('href', href); a.textContent = href; tTd.appendChild(a);
  }
  tr.appendChild(sTd); tr.appendChild(tTd);
  return tr;
}

function makeOpenEmail(doc, { id, name, email, subject, body }) {
  const wrap = doc.createElement('div');
  wrap.setAttribute('data-legacy-thread-id', id);
  const sp = doc.createElement('span');
  sp.className = 'gD'; sp.setAttribute('email', email); sp.setAttribute('name', name); sp.textContent = name;
  const h2 = doc.createElement('h2'); h2.className = 'hP'; h2.textContent = subject;
  const bd = doc.createElement('div'); bd.className = 'a3s aiL'; bd.textContent = body;
  wrap.appendChild(sp); wrap.appendChild(h2); wrap.appendChild(bd);
  return wrap;
}

function setupEnv({ hash = '#inbox', fetchImpl }) {
  const doc = new MiniDoc();
  const main = doc.createElement('div'); main.setAttribute('role', 'main');
  const table = doc.createElement('table');
  main.appendChild(table);
  doc.body.appendChild(main);

  const memStore = {
    tf_settings: {
      backendUrl: 'http://127.0.0.1:5000',
      protectionEnabled: true,
      urlScanningEnabled: true,
      emailScanningConsent: true,
      autoInboxScanEnabled: true,
      preOpenProtectionEnabled: true,
      suspiciousEmailWarningsEnabled: true,
      telemetryEnabled: false,
      cacheTtlMinutes: 30,
    },
  };

  globalThis.window = {
    location: { hostname: 'mail.google.com', hash, href: `https://mail.google.com/mail/u/0/${hash}` },
    addEventListener() {},
    dispatchEvent() {},
    __tfEmailScannerLoaded: false,
  };
  globalThis.document = doc;
  globalThis.MouseEvent = MiniEv;
  globalThis.KeyboardEvent = MiniEv;
  globalThis.fetch = fetchImpl;

  return { doc, main, table, memStore };
}

test('scanEmailBackend handles slow backend timeout accurately and passes scan_scope', async () => {
  const origFetch = globalThis.fetch;
  const origChrome = globalThis.chrome;
  let capturedBody = null;

  globalThis.chrome = {
    storage: {
      local: {
        async get() { return { tf_settings: { backendUrl: 'http://127.0.0.1:5000' } }; },
      },
    },
  };

  try {
    // 1. Slow request aborted by timeoutMs
    globalThis.fetch = (url, opts) => {
      capturedBody = JSON.parse(opts.body);
      return new Promise((_, reject) => {
        opts.signal.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    };
    const { scanEmailBackend } = await import('../services/api_client.js');
    await assert.rejects(
      () => scanEmailBackend({
        subject: 'High-paying roles from brands like Genpact!',
        body: 'Hi from Jia at Unstop!',
        scanScope: 'inbox_preview',
        timeoutMs: 40,
      }),
      (err) => err.code === 'TIMEOUT' && /40ms/.test(err.message)
    );
    assert.equal(capturedBody.scan_scope, 'inbox_preview');

    // 2. Backend unavailable (network TypeError)
    globalThis.fetch = async () => { throw new TypeError('Failed to fetch'); };
    await assert.rejects(
      () => scanEmailBackend({ subject: 'Test', body: 'Body', timeoutMs: 200 }),
      (err) => err.code === 'OFFLINE'
    );
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
  }
});

test('email_analyzer classifies timeout, offline, SAFE, UNVERIFIED, and MALICIOUS accurately', async () => {
  const origFetch = globalThis.fetch;
  const origChrome = globalThis.chrome;
  const store = {
    tf_settings: {
      backendUrl: 'http://127.0.0.1:5000',
      protectionEnabled: true,
      urlScanningEnabled: true,
      emailScanningConsent: true,
      cacheTtlMinutes: 30,
    },
    tf_url_cache: {},
  };
  globalThis.chrome = {
    storage: {
      local: {
        async get(k) { return typeof k === 'string' ? { [k]: store[k] } : { ...store }; },
        async set(o) { Object.assign(store, o); },
      },
    },
  };

  try {
    const { analyzeEmailContent } = await import('../services/email_analyzer.js');

    // 1. Success (SAFE) — Unstop / Genpact email
    globalThis.fetch = async () => ({
      ok: true, status: 200,
      async json() {
        return { module: 'email', prediction: 'LEGITIMATE', risk_score: 8.49, confidence: 0.9151, reasons: ['Normal'], model_version: 'email_tfidf_lr_v1' };
      },
    });
    const safeRes = await analyzeEmailContent({
      subject: 'High-paying roles from brands like Genpact!',
      body: 'Hi from Jia at Unstop!',
      scanScope: 'inbox_preview',
    });
    assert.equal(safeRes.classification, 'SAFE');
    assert.equal(safeRes.status, 'SCANNED');

    // 2. Backend unavailable
    globalThis.fetch = async () => { throw new TypeError('Failed to fetch'); };
    const offRes = await analyzeEmailContent({ subject: 'Test', body: 'Hello' });
    assert.equal(offRes.classification, 'SCAN_UNAVAILABLE');
    assert.equal(offRes.scanErrorCode, 'OFFLINE');
    assert.notEqual(offRes.classification, 'MALICIOUS');
    assert.notEqual(offRes.classification, 'SAFE');

    // 3. Backend timeout
    globalThis.fetch = async () => { const e = new Error('Aborted'); e.name = 'AbortError'; throw e; };
    const toRes = await analyzeEmailContent({ subject: 'Test', body: 'Hello' });
    assert.equal(toRes.classification, 'SCAN_UNAVAILABLE');
    assert.equal(toRes.scanErrorCode, 'TIMEOUT');
    assert.match(toRes.reasons.join(' '), /timed out/i);

    // 4. ML-only PHISHING without confirmed malicious link -> UNVERIFIED
    globalThis.fetch = async () => ({
      ok: true, status: 200,
      async json() {
        return { module: 'email', prediction: 'PHISHING', risk_score: 85.0, confidence: 0.85, reasons: ['Suspicious terms'], model_version: 'email_tfidf_lr_v1' };
      },
    });
    const unvRes = await analyzeEmailContent({ subject: 'Urgent check', body: 'Review account' });
    assert.equal(unvRes.classification, 'UNVERIFIED');

    // 5. Confirmed malicious link -> MALICIOUS
    globalThis.fetch = async (url) => {
      if (String(url).endsWith('/api/url/verify')) {
        return {
          ok: true, status: 200,
          async json() {
            return { verified: true, classification: 'MALICIOUS', prediction: 'PHISHING', risk_score: 99.0, should_block: true, model_version: 'url_v2_lr' };
          },
        };
      }
      return {
        ok: true, status: 200,
        async json() {
          return { module: 'email', prediction: 'PHISHING', risk_score: 90.0, confidence: 0.9, reasons: ['Phish'], model_version: 'email_tfidf_lr_v1' };
        },
      };
    };
    const malRes = await analyzeEmailContent({
      subject: 'Urgent login',
      body: 'Click https://evil-phish-demo.example/login',
      links: ['https://evil-phish-demo.example/login'],
    });
    assert.equal(malRes.classification, 'MALICIOUS');
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
  }
});

test('email_scanner enforces cooldown on timeout, keeps amber UI for unavailable/spam, and allows Continue Viewing (Unverified)', async () => {
  const { doc, main, table, memStore } = setupEnv({ hash: '#spam', fetchImpl: async () => { throw new TypeError('Failed to fetch'); } });
  let emailScanCalls = 0;

  const storageMod = await import('../services/storage_service.js');
  const protMod = await import('../background/protection_manager.js');

  globalThis.chrome = {
    runtime: {
      id: 'mcllamlfagbefoolaljhajgoogbnnljd',
      lastError: null,
      getURL: (p) => `chrome-extension://mcllamlfagbefoolaljhajgoogbnnljd/${p}`,
      sendMessage: (msg, cb) => {
        (async () => {
          if (msg.type === 'TF_GET_EMAIL_SETTINGS') {
            cb({ ok: true, data: await storageMod.getSettings() });
          } else if (msg.type === 'TF_SCAN_EMAIL') {
            emailScanCalls += 1;
            const data = await protMod.evaluateEmailPayload(msg);
            cb({ ok: true, data });
          } else {
            cb({ ok: false, error: 'Unsupported' });
          }
        })();
      },
    },
    storage: {
      local: {
        async get(k) { return typeof k === 'string' ? { [k]: memStore[k] } : { ...memStore }; },
        async set(o) { Object.assign(memStore, o); },
      },
    },
  };

  const adapterCode = fs.readFileSync(path.join(EXT_ROOT, 'content/gmail_adapter.js'), 'utf8');
  const scannerCode = fs.readFileSync(path.join(EXT_ROOT, 'content/email_scanner.js'), 'utf8');
  new Function(adapterCode)();
  new Function(scannerCode)();
  await window.__tfEmailScannerTestApi.refreshSettings();

  const row = makeRow(doc, {
    id: 'spam-unstop-1',
    name: 'Jia at Unstop',
    email: 'jia@unstop.example',
    subject: 'High-paying roles from brands like Genpact!',
    snippet: 'Check out roles today.',
  });
  let opened = false;
  row.querySelector('.y6').addEventListener('click', () => {
    opened = true;
    main.appendChild(makeOpenEmail(doc, {
      id: 'spam-unstop-1',
      name: 'Jia at Unstop',
      email: 'jia@unstop.example',
      subject: 'High-paying roles from brands like Genpact!',
      body: 'Apply now for roles at Genpact.',
    }));
  });
  table.appendChild(row);

  // First scan fails offline -> SCAN_UNAVAILABLE
  await window.__tfEmailScannerTestApi.scanVisibleInboxRows();
  assert.equal(emailScanCalls, 1);
  assert.equal(row.querySelector('.tf-inbox-badge')?.getAttribute('data-tf-classification'), 'SCAN_UNAVAILABLE');

  // Repeated scan within cooldown must NOT duplicate backend request!
  await window.__tfEmailScannerTestApi.scanVisibleInboxRows();
  assert.equal(emailScanCalls, 1);

  // Clicking row shows amber SCAN UNAVAILABLE modal (NOT red danger) with Spam folder note + Continue Viewing button
  row.querySelector('.bog').click();
  const modal = doc.getElementById('tf-preopen-warning-modal');
  assert.ok(modal);
  assert.ok(modal.classList.contains('tf-overlay-warn'), 'SCAN_UNAVAILABLE must use amber warning styling, not red danger');
  assert.ok(modal.textContent.includes('SCAN UNAVAILABLE'));
  assert.ok(modal.textContent.includes('Gmail itself also disables external images and links'));
  const openBtn = doc.getElementById('tf-btn-view-spam');
  assert.equal(openBtn.textContent, 'Continue Viewing (Unverified)');

  // Clicking Continue Viewing (Unverified) opens email cleanly and does NOT lock content behind an overlay
  openBtn.click();
  assert.equal(opened, true);
  assert.equal(doc.getElementById('tf-preopen-warning-modal'), null);
  assert.equal(doc.getElementById('tf-stage2-overlay'), null);

  // Even when Stage 2 runs explicitly while backend is unavailable, already-approved email shows readable amber banner
  await window.__tfEmailScannerTestApi.scanVisibleOpenEmail();
  assert.equal(doc.getElementById('tf-stage2-overlay'), null);
  const banner = doc.getElementById('tf-email-protection-banner');
  assert.ok(banner);
  assert.ok(banner.textContent.includes('Email Scan Unavailable (Unverified)'));
  assert.ok(banner.textContent.includes('Gmail Spam folder'));
});

test('Stage 2 unavailable email shows amber modal with Continue Viewing (Unverified) and unblocks content on click', async () => {
  const { doc, main, memStore } = setupEnv({ hash: '#inbox', fetchImpl: async () => { throw new TypeError('Failed to fetch'); } });
  const storageMod = await import('../services/storage_service.js');
  const protMod = await import('../background/protection_manager.js');

  globalThis.chrome = {
    runtime: {
      id: 'mcllamlfagbefoolaljhajgoogbnnljd',
      lastError: null,
      getURL: (p) => `chrome-extension://mcllamlfagbefoolaljhajgoogbnnljd/${p}`,
      sendMessage: (msg, cb) => {
        (async () => {
          if (msg.type === 'TF_GET_EMAIL_SETTINGS') cb({ ok: true, data: await storageMod.getSettings() });
          else if (msg.type === 'TF_SCAN_EMAIL') cb({ ok: true, data: await protMod.evaluateEmailPayload(msg) });
          else cb({ ok: false, error: 'Unsupported' });
        })();
      },
    },
    storage: {
      local: {
        async get(k) { return typeof k === 'string' ? { [k]: memStore[k] } : { ...memStore }; },
        async set(o) { Object.assign(memStore, o); },
      },
    },
  };

  new Function(fs.readFileSync(path.join(EXT_ROOT, 'content/gmail_adapter.js'), 'utf8'))();
  new Function(fs.readFileSync(path.join(EXT_ROOT, 'content/email_scanner.js'), 'utf8'))();
  await window.__tfEmailScannerTestApi.refreshSettings();

  main.appendChild(makeOpenEmail(doc, {
    id: 'inbox-s2-unavail-1',
    name: 'Jia at Unstop',
    email: 'jia@unstop.example',
    subject: 'High-paying roles from brands like Genpact!',
    body: 'Apply now for roles at Genpact.',
  }));

  await window.__tfEmailScannerTestApi.scanVisibleOpenEmail();
  const overlay = doc.getElementById('tf-stage2-overlay');
  assert.ok(overlay);
  assert.ok(overlay.classList.contains('tf-overlay-warn'), 'Stage 2 SCAN_UNAVAILABLE must use amber styling');
  assert.ok(overlay.textContent.includes('STAGE 2 SCAN UNAVAILABLE'));
  const contBtn = doc.getElementById('tf-stage2-preview-anyway');
  assert.equal(contBtn.textContent, 'Continue Viewing (Unverified)');

  contBtn.click();
  assert.equal(doc.getElementById('tf-stage2-overlay'), null);
  const banner = doc.getElementById('tf-email-protection-banner');
  assert.ok(banner);
  assert.ok(banner.textContent.includes('Email Scan Unavailable (Unverified)'));
});
