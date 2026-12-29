/**
 * Exact-origin safeguards for official Google/Gmail services and loopback hosts.
 * Intentionally avoids broad google.com or *.google.com whitelists so user-hosted
 * content (e.g. sites.google.com, docs.google.com) and lookalike domains remain inspected.
 */

export const PROTECTED_GOOGLE_EXACT_HOSTS = Object.freeze([
  'mail.google.com',
  'accounts.google.com',
  'gmail.com',
  'www.gmail.com',
  'www.google.com',
  'ssl.gstatic.com',
  'www.gstatic.com',
  'apis.google.com',
  'oauth2.googleapis.com',
  'workspace.google.com',
]);

const PROTECTED_GOOGLE_HOST_SET = new Set(PROTECTED_GOOGLE_EXACT_HOSTS);

export const LOOPBACK_HOSTS = Object.freeze([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
]);

const LOOPBACK_HOST_SET = new Set(LOOPBACK_HOSTS);

function parseCandidateUrl(rawInput) {
  if (typeof rawInput !== 'string') return null;
  const trimmed = rawInput.trim();
  if (!trimmed) return null;
  try {
    return trimmed.includes('://') ? new URL(trimmed) : new URL(`https://${trimmed}`);
  } catch {
    return null;
  }
}

export function isLoopbackHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/\.+$/, '');
  return LOOPBACK_HOST_SET.has(h);
}

/**
 * Returns true ONLY for exact HTTPS matches on official Google/Gmail hosts.
 */
export function isProtectedGoogleExactUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  const hostname = (parsed.hostname || '').toLowerCase().replace(/\.+$/, '');
  return PROTECTED_GOOGLE_HOST_SET.has(hostname);
}

/**
 * Returns true if a URL or bare hostname must be rejected from manual blocklisting.
 */
export function isProtectedFromManualBlock(rawUrlOrHost) {
  const parsed = parseCandidateUrl(rawUrlOrHost);
  if (!parsed) {
    return { protected: false, reason: null, hostname: null };
  }
  const hostname = (parsed.hostname || '').toLowerCase().replace(/\.+$/, '');
  if (!hostname) {
    return { protected: false, reason: null, hostname: null };
  }
  if (LOOPBACK_HOST_SET.has(hostname)) {
    return {
      protected: true,
      hostname,
      reason: `Protected loopback host "${hostname}" cannot be blocked.`,
    };
  }
  if (PROTECTED_GOOGLE_HOST_SET.has(hostname)) {
    return {
      protected: true,
      hostname,
      reason: `Protected official Google/Gmail host "${hostname}" cannot be blocked.`,
    };
  }
  return { protected: false, reason: null, hostname };
}

/**
 * Check whether an installed ML DNR rule (30000..39999) targets an exact protected
 * official HTTPS Google/Gmail URL or loopback host so stale false-positive rules
 * can be pruned without affecting unrelated protection rules.
 */
export function isStaleProtectedMlRule(rule) {
  const filter = String(rule?.condition?.urlFilter || '').trim();
  if (!filter || (!filter.startsWith('http://') && !filter.startsWith('https://'))) {
    return false;
  }
  if (isProtectedGoogleExactUrl(filter)) {
    return true;
  }
  try {
    const parsed = new URL(filter);
    return isLoopbackHost(parsed.hostname);
  } catch {
    return false;
  }
}

/**
 * Check whether a stored custom-blocklist entry matches an exact protected host or loopback.
 */
export function isProtectedCustomBlockEntry(rawEntry) {
  const check = isProtectedFromManualBlock(rawEntry);
  return check.protected;
}
