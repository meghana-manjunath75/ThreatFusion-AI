/**
 * Pure domain normalization, matching, and Chrome DNR rule construction utilities.
 * Zero chrome.* runtime dependencies so both MV3 extension and unit tests can import directly.
 */

export const CUSTOM_BLOCK_RULE_ID_MIN = 10000;
export const CUSTOM_BLOCK_RULE_ID_MAX = 19999;
export const CUSTOM_STRICT_RULE_ID_OFFSET = 10000; // 20000..29999
export const ML_THREAT_RULE_ID_MIN = 30000;
export const ML_THREAT_RULE_ID_MAX = 39999;

export const CUSTOM_BLOCK_PRIORITY = 100;
export const CUSTOM_STRICT_SUBRESOURCE_PRIORITY = 90;
export const ML_THREAT_PRIORITY = 50;

export const STRICT_SUBRESOURCE_TYPES = [
  'sub_frame',
  'stylesheet',
  'script',
  'image',
  'font',
  'object',
  'xmlhttprequest',
  'ping',
  'media',
  'websocket',
  'other',
];

const UNSUPPORTED_SCHEMES = [
  'chrome:',
  'chrome-extension:',
  'edge:',
  'about:',
  'file:',
  'javascript:',
  'data:',
  'blob:',
];

const SUSPICIOUS_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'verification',
  'update',
  'secure',
  'account',
  'banking',
  'confirm',
  'password',
  'credential',
  'webscr',
  'cmd',
  'auth',
  'wallet',
  'recover',
  'unlock',
  'suspend',
  'billing',
];

const SENSITIVE_BRANDS = [
  'paypal',
  'apple',
  'amazon',
  'microsoft',
  'google',
  'facebook',
  'netflix',
  'chase',
  'wellsfargo',
  'bankofamerica',
  'citibank',
  'instagram',
  'whatsapp',
  'dropbox',
  'icloud',
  'adobe',
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  'goo.gl',
  't.co',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'adf.ly',
  'bit.do',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'club',
  'work',
  'click',
  'link',
  'info',
  'ru',
  'pw',
  'cc',
  'su',
  'buzz',
  'rest',
]);

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function isValidDomainHostname(hostname) {
  if (!hostname || hostname.length > 253) return false;
  if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1') return false;
  if (IPV4_REGEX.test(hostname)) return true;

  const labels = hostname.split('.');
  if (labels.length < 2) return false;
  if (!labels.every((label) => DOMAIN_LABEL_REGEX.test(label))) return false;

  const tld = labels[labels.length - 1];
  if (tld.length < 2) return false;
  if (/^\d+$/.test(tld)) return false;
  return true;
}

/**
 * Normalize a user-supplied domain or URL into a canonical lowercase hostname.
 * Strips schemes, ports, paths, query params, wildcards (*.) and leading www.
 * Returns null if the entry is invalid or protected (localhost/browser-internal).
 */
export function normalizeDomain(rawEntry) {
  if (typeof rawEntry !== 'string') return null;
  let cleaned = rawEntry.trim().toLowerCase();
  if (!cleaned) return null;

  if (UNSUPPORTED_SCHEMES.some((scheme) => cleaned.startsWith(scheme))) {
    return null;
  }

  // Strip wildcard / dot prefixes when supplied without scheme (e.g. *.hitv.app, .hitv.app)
  if (!cleaned.includes('://')) {
    cleaned = cleaned.replace(/^\*+\./, '').replace(/^\.+/, '');
    if (!cleaned || /\s/.test(cleaned)) return null;
  }

  const parseTarget = cleaned.includes('://') ? cleaned : `http://${cleaned}`;
  let parsed;
  try {
    parsed = new URL(parseTarget);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }

  let hostname = (parsed.hostname || '').toLowerCase().replace(/\.+$/, '');
  if (hostname.startsWith('www.')) {
    hostname = hostname.slice(4);
  }

  if (!isValidDomainHostname(hostname)) {
    return null;
  }

  return hostname;
}

/**
 * Normalize and deduplicate a list (or delimiter-separated string) of domains.
 */
export function normalizeDomainList(entries) {
  const rawList = Array.isArray(entries)
    ? entries
    : typeof entries === 'string'
    ? entries.split(/[\r\n,;]+/)
    : [];

  const seen = new Set();
  const domains = [];
  const invalid = [];

  for (const item of rawList) {
    const trimmed = String(item ?? '').trim();
    if (!trimmed) continue;
    const norm = normalizeDomain(trimmed);
    if (!norm) {
      invalid.push(trimmed);
      continue;
    }
    if (!seen.has(norm)) {
      seen.add(norm);
      domains.push(norm);
    }
  }

  return { domains, invalid };
}

/**
 * Extract lowercase hostname (without trailing dot) from an HTTP/HTTPS URL or bare host.
 */
export function extractHostname(rawUrlOrHost) {
  if (typeof rawUrlOrHost !== 'string') return null;
  const trimmed = rawUrlOrHost.trim();
  if (!trimmed) return null;
  try {
    const parsed = trimmed.includes('://') ? new URL(trimmed) : new URL(`http://${trimmed}`);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return (parsed.hostname || '').toLowerCase().replace(/\.+$/, '') || null;
  } catch {
    return null;
  }
}

/**
 * Exact domain or subdomain suffix match.
 * e.g. hitv.app matches hitv.app, www.hitv.app, sub.hitv.app; NOT nothitv.app or hitv.app.evil.com.
 */
export function isHostnameBlockedByDomain(hostname, blockedDomain) {
  if (!hostname || !blockedDomain) return false;
  const h = hostname.toLowerCase().replace(/\.+$/, '');
  const d = blockedDomain.toLowerCase().replace(/\.+$/, '');
  return h === d || h.endsWith(`.${d}`);
}

/**
 * Find the matching normalized domain in blocklist for an HTTP/HTTPS URL.
 * Returns the longest matching blocked domain or null.
 */
export function findMatchingBlockedDomain(rawUrl, blocklist) {
  if (typeof rawUrl !== 'string' || !Array.isArray(blocklist) || blocklist.length === 0) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  const hostname = (parsed.hostname || '').toLowerCase().replace(/\.+$/, '');
  if (!hostname) return null;

  // Never block local ThreatFusion backend or frontend dev server
  if (
    (hostname === '127.0.0.1' || hostname === 'localhost') &&
    (parsed.port === '5000' || parsed.port === '5173')
  ) {
    return null;
  }

  let bestMatch = null;
  for (const entry of blocklist) {
    const norm = normalizeDomain(entry);
    if (!norm) continue;
    if (isHostnameBlockedByDomain(hostname, norm)) {
      if (!bestMatch || norm.length > bestMatch.length) {
        bestMatch = norm;
      }
    }
  }
  return bestMatch;
}

/**
 * FNV-1a 32-bit hash mapped into a deterministic rule ID range with linear probing.
 */
export function allocateDeterministicRuleId(key, minId, maxId, usedIds) {
  const span = maxId - minId + 1;
  let hash = 2166136261;
  for (let i = 0; i < key.length; i += 1) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  const startOffset = hash % span;
  for (let step = 0; step < span; step += 1) {
    const candidate = minId + ((startOffset + step) % span);
    if (!usedIds.has(candidate)) {
      usedIds.add(candidate);
      return candidate;
    }
  }
  throw new Error(`Rule ID space exhausted (${minId}..${maxId})`);
}

export function buildCustomBlockWarningUrl(
  domain,
  getUrlFn,
  { strictMode = false, targetUrl = '' } = {}
) {
  const params = new URLSearchParams({
    url: targetUrl || `https://${domain}/`,
    domain,
    source: 'custom_blocklist',
    classification: 'MALICIOUS',
    prediction: 'BLOCKED',
    block_source: 'USER_CONFIGURED_BLOCKLIST',
    risk_score: 'NOT_SCORED',
    model_version: strictMode ? 'custom_blocklist_strict_v1' : 'custom_blocklist_v1',
    reasons: JSON.stringify([`Domain "${domain}" is listed in your Custom Blocklist.`]),
  });
  const rel = `warning/warning.html?${params.toString()}`;
  return typeof getUrlFn === 'function' ? getUrlFn(rel) : `/${rel}`;
}

/**
 * Build the authoritative Chrome MV3 DeclarativeNetRequest rule set for custom blocklist domains.
 */
export function buildCustomBlockDnrRules(
  rawDomains,
  { getUrlFn = null, strictMode = false } = {}
) {
  const { domains } = normalizeDomainList(rawDomains);
  const usedIds = new Set();
  const rules = [];
  const domainRuleMap = {};

  for (const domain of domains) {
    const mainRuleId = allocateDeterministicRuleId(
      domain,
      CUSTOM_BLOCK_RULE_ID_MIN,
      CUSTOM_BLOCK_RULE_ID_MAX,
      usedIds
    );
    const warningUrl = buildCustomBlockWarningUrl(domain, getUrlFn, { strictMode });

    const mainRule = {
      id: mainRuleId,
      priority: CUSTOM_BLOCK_PRIORITY,
      action: {
        type: 'redirect',
        redirect: { url: warningUrl },
      },
      condition: {
        urlFilter: `||${domain}^`,
        requestDomains: [domain],
        resourceTypes: ['main_frame'],
      },
    };
    rules.push(mainRule);

    const idsForDomain = [mainRuleId];
    if (strictMode) {
      const subRuleId = mainRuleId + CUSTOM_STRICT_RULE_ID_OFFSET;
      const subRule = {
        id: subRuleId,
        priority: CUSTOM_STRICT_SUBRESOURCE_PRIORITY,
        action: { type: 'block' },
        condition: {
          urlFilter: `||${domain}^`,
          requestDomains: [domain],
          resourceTypes: STRICT_SUBRESOURCE_TYPES,
        },
      };
      rules.push(subRule);
      idsForDomain.push(subRuleId);
    }

    domainRuleMap[domain] = idsForDomain;
  }

  return { domains, rules, domainRuleMap };
}

/**
 * Extract the second-level domain label (e.g., "google" from "accounts.google.com").
 */
function extractPrimaryDomainLabel(hostname) {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length < 2) return hostname;
  return parts[parts.length - 2];
}

/**
 * Assess whether an ML PHISHING prediction has sufficient multi-signal lexical evidence
 * to trigger automatic navigation blocking, without hardcoding popular-domain exceptions.
 */
export function assessMlBlockingDecision(rawUrl, scanResult, settings = {}) {
  const validStates = new Set([
    'TRUSTED',
    'SAFE',
    'SUSPICIOUS',
    'MALICIOUS',
    'GOVERNMENT_RESTRICTED',
    'UNVERIFIED',
  ]);
  if (scanResult?.verified && validStates.has(String(scanResult?.classification || '').toUpperCase())) {
    const cls = String(scanResult.classification).toUpperCase();
    const predUpper = String(scanResult?.prediction || '').toUpperCase();
    return {
      shouldBlock: Boolean(scanResult.should_block),
      shouldWarn: Boolean(scanResult.should_warn),
      classification: cls,
      blockSource: scanResult.block_source || null,
      mlFlagged: ['PHISHING', 'MALICIOUS', 'ATTACK'].includes(predUpper),
      indicatorCount: 0,
      strongIndicator: cls === 'MALICIOUS',
    };
  }

  const prediction = String(scanResult?.prediction || '').toUpperCase();
  const mlFlagged = ['PHISHING', 'MALICIOUS', 'ATTACK'].includes(prediction);
  const riskScore = Number(scanResult?.risk_score ?? 0);
  const confidence = Number(scanResult?.confidence ?? 0);
  const strictMode = Boolean(settings.strictMode);
  const isHttpsUrl = String(rawUrl || '').toLowerCase().startsWith('https://');

  if (!mlFlagged) {
    let classification = 'SAFE';
    let shouldWarn = false;
    if (riskScore >= 45 || (!isHttpsUrl && riskScore >= 30)) {
      classification = 'UNVERIFIED';
      shouldWarn = strictMode;
    } else if (isHttpsUrl && riskScore <= 20 && confidence >= 0.8) {
      classification = 'TRUSTED';
    }
    return {
      shouldBlock: false,
      shouldWarn,
      classification,
      mlFlagged: false,
      indicatorCount: 0,
      strongIndicator: false,
    };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      shouldBlock: false,
      shouldWarn: true,
      classification: 'SUSPICIOUS',
      mlFlagged: true,
      indicatorCount: 0,
      strongIndicator: false,
    };
  }

  const lowerUrl = rawUrl.toLowerCase();
  const hostname = (parsed.hostname || '').toLowerCase();
  const hostParts = hostname.split('.').filter(Boolean);
  const tld = hostParts.length >= 2 ? hostParts[hostParts.length - 1] : '';
  const subdomainCount = Math.max(0, hostParts.length - 2);
  const primaryLabel = extractPrimaryDomainLabel(hostname);
  const nonPrimaryText = [
    hostParts.slice(0, Math.max(0, hostParts.length - 2)).join('.'),
    parsed.pathname || '',
    parsed.search || '',
  ]
    .join(' ')
    .toLowerCase();

  const hasIp = IPV4_REGEX.test(hostname);
  const hasPunycode = hostname.includes('xn--');
  const hasSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
  const bareHost = hostname.startsWith('www.') ? hostname.slice(4) : hostname;
  const hasShortener = URL_SHORTENERS.has(bareHost);
  const hasAtSymbol = lowerUrl.includes('@');
  const isLongUrl = rawUrl.length > 75;
  const hasDeepSubdomains = subdomainCount >= 3;
  const isHttp = parsed.protocol === 'http:';

  const keywordHits = SUSPICIOUS_KEYWORDS.filter((kw) => lowerUrl.includes(kw)).length;
  // Brand impersonation: brand appears outside the host's own primary domain label
  const hasExternalBrandImpersonation = SENSITIVE_BRANDS.some(
    (brand) => nonPrimaryText.includes(brand) && !primaryLabel.includes(brand)
  );

  let indicatorCount = 0;
  if (hasIp) indicatorCount += 2;
  if (hasPunycode) indicatorCount += 2;
  if (hasSuspiciousTld) indicatorCount += 1;
  if (hasShortener) indicatorCount += 1;
  if (hasAtSymbol) indicatorCount += 2;
  if (hasDeepSubdomains) indicatorCount += 1;
  if (isLongUrl) indicatorCount += 1;
  if (keywordHits >= 2) indicatorCount += 2;
  else if (keywordHits === 1) indicatorCount += 1;
  if (hasExternalBrandImpersonation) indicatorCount += 1;
  if (isHttp && indicatorCount >= 1) indicatorCount += 1;

  const strongIndicator =
    hasIp ||
    hasPunycode ||
    hasAtSymbol ||
    (hasSuspiciousTld && keywordHits >= 1) ||
    (hasExternalBrandImpersonation && keywordHits >= 1);

  const shouldBlock = strictMode
    ? (strongIndicator && riskScore >= 50) || (indicatorCount >= 2 && riskScore >= 50)
    : (strongIndicator && riskScore >= 70) || (indicatorCount >= 2 && riskScore >= 65);

  return {
    shouldBlock,
    shouldWarn: !shouldBlock,
    classification: shouldBlock ? 'MALICIOUS' : 'SUSPICIOUS',
    mlFlagged: true,
    indicatorCount,
    strongIndicator,
  };
}

/**
 * Validate backend API URL: allows HTTP only for loopback hosts, requires HTTPS for remote hosts.
 */
export function validateBackendUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, url: null, error: 'Backend URL cannot be empty.' };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, url: null, error: 'Backend URL must be a valid URL.' };
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'http:' && proto !== 'https:') {
    return { ok: false, url: null, error: 'Backend URL must use HTTP (localhost only) or HTTPS.' };
  }
  const host = (parsed.hostname || '').toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  if (proto === 'http:' && !isLoopback) {
    return {
      ok: false,
      url: null,
      error: 'Remote backend URLs must use HTTPS (HTTP is permitted only for localhost/127.0.0.1).',
    };
  }
  const normalizedBase = parsed.toString().replace(/\/+$/, '').replace(/\/api$/i, '');
  return { ok: true, url: normalizedBase, error: null };
}
