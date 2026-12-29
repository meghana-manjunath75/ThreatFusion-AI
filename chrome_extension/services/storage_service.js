/**
 * Chrome Storage wrapper for ThreatFusion AI settings, model-version-aware URL cache,
 * scan history, blocked events, email alerts, and browser telemetry.
 * Raw email bodies are NEVER stored persistently.
 */

import { normalizeDomain, normalizeDomainList } from './domain_utils.js';

export const DEFAULT_SETTINGS = {
  backendUrl: 'http://127.0.0.1:5000',
  apiKey: '',
  protectionEnabled: true,
  strictMode: false,
  urlScanningEnabled: true,
  emailScanningConsent: false, // Explicit opt-in required before inspecting Gmail text
  autoInboxScanEnabled: true,
  preOpenProtectionEnabled: true,
  suspiciousEmailWarningsEnabled: true,
  telemetryEnabled: true,
  blockMaliciousLinks: true,
  theme: 'dark', // Default theme: Dark (matches Hex-Prism Nexus obsidian palette)
  cacheTtlMinutes: 30,
};

export const DEFAULT_CUSTOM_BLOCKLIST = ['hitv.app', 'castleapp.com'];

const MAX_HISTORY = 150;
const MAX_ALERTS = 100;
const MAX_CACHE_ENTRIES = 300;

export async function getSettings() {
  const res = await chrome.storage.local.get('tf_settings');
  return { ...DEFAULT_SETTINGS, ...(res.tf_settings || {}) };
}

export async function saveSettings(partial) {
  const current = await getSettings();
  const next = { ...current, ...partial };
  await chrome.storage.local.set({ tf_settings: next });
  return next;
}

export async function getCachedUrlResult(normalizedUrl, expectedModelVersion = null) {
  const res = await chrome.storage.local.get('tf_url_cache');
  const cache = res.tf_url_cache || {};
  const entry = cache[normalizedUrl];
  if (!entry) return null;

  if (Date.now() > entry.expiresAt) {
    delete cache[normalizedUrl];
    await chrome.storage.local.set({ tf_url_cache: cache });
    return null;
  }
  if (expectedModelVersion && entry.result?.model_version !== expectedModelVersion) {
    return null;
  }
  return entry.result;
}

export async function setCachedUrlResult(normalizedUrl, result, ttlMinutes = 30) {
  const res = await chrome.storage.local.get('tf_url_cache');
  const cache = res.tf_url_cache || {};
  const keys = Object.keys(cache);
  if (keys.length >= MAX_CACHE_ENTRIES) {
    // Evict oldest entry
    let oldestKey = keys[0];
    for (const k of keys) {
      if ((cache[k]?.cachedAt || 0) < (cache[oldestKey]?.cachedAt || 0)) {
        oldestKey = k;
      }
    }
    delete cache[oldestKey];
  }
  cache[normalizedUrl] = {
    result,
    cachedAt: Date.now(),
    expiresAt: Date.now() + ttlMinutes * 60 * 1000,
  };
  await chrome.storage.local.set({ tf_url_cache: cache });
}

export async function clearUrlCache() {
  await chrome.storage.local.set({ tf_url_cache: {} });
}

export async function appendScanHistory(entry) {
  const res = await chrome.storage.local.get('tf_scan_history');
  const list = Array.isArray(res.tf_scan_history) ? res.tf_scan_history : [];
  const next = [{ ...entry, timestamp: entry.timestamp || new Date().toISOString() }, ...list].slice(0, MAX_HISTORY);
  await chrome.storage.local.set({ tf_scan_history: next });
  return next;
}

export async function getScanHistory() {
  const res = await chrome.storage.local.get('tf_scan_history');
  return Array.isArray(res.tf_scan_history) ? res.tf_scan_history : [];
}

export async function appendBlockedEvent(entry) {
  const res = await chrome.storage.local.get('tf_blocked_events');
  const list = Array.isArray(res.tf_blocked_events) ? res.tf_blocked_events : [];
  const next = [{ ...entry, timestamp: entry.timestamp || new Date().toISOString() }, ...list].slice(0, MAX_ALERTS);
  await chrome.storage.local.set({ tf_blocked_events: next });
  return next;
}

export async function getBlockedEvents() {
  const res = await chrome.storage.local.get('tf_blocked_events');
  return Array.isArray(res.tf_blocked_events) ? res.tf_blocked_events : [];
}

export async function appendEmailAlert(entry) {
  // Never store raw email body
  const sanitized = {
    subjectPreview: String(entry.subjectPreview || 'Email Alert').slice(0, 80),
    prediction: entry.prediction,
    risk_score: entry.risk_score,
    model_version: entry.model_version,
    suspiciousLinkCount: Number(entry.suspiciousLinkCount || 0),
    reasons: Array.isArray(entry.reasons) ? entry.reasons.slice(0, 5) : [],
    timestamp: entry.timestamp || new Date().toISOString(),
  };
  const res = await chrome.storage.local.get('tf_email_alerts');
  const list = Array.isArray(res.tf_email_alerts) ? res.tf_email_alerts : [];
  const next = [sanitized, ...list].slice(0, MAX_ALERTS);
  await chrome.storage.local.set({ tf_email_alerts: next });
  return next;
}

export async function getEmailAlerts() {
  const res = await chrome.storage.local.get('tf_email_alerts');
  return Array.isArray(res.tf_email_alerts) ? res.tf_email_alerts : [];
}

export async function setTabStatus(tabId, statusObj) {
  const res = await chrome.storage.local.get('tf_tab_status');
  const map = res.tf_tab_status || {};
  map[String(tabId)] = { ...statusObj, updatedAt: new Date().toISOString() };
  await chrome.storage.local.set({ tf_tab_status: map });
}

export async function getTabStatus(tabId) {
  const res = await chrome.storage.local.get('tf_tab_status');
  const map = res.tf_tab_status || {};
  return map[String(tabId)] || null;
}

export async function getCustomBlocklist() {
  const res = await chrome.storage.local.get('tf_custom_blocklist');
  if (res.tf_custom_blocklist === undefined) {
    const { domains } = normalizeDomainList(DEFAULT_CUSTOM_BLOCKLIST);
    await chrome.storage.local.set({ tf_custom_blocklist: domains });
    return domains;
  }
  const { domains } = normalizeDomainList(Array.isArray(res.tf_custom_blocklist) ? res.tf_custom_blocklist : []);
  return domains;
}

export async function saveCustomBlocklist(entries) {
  const { domains, invalid } = normalizeDomainList(entries);
  await chrome.storage.local.set({ tf_custom_blocklist: domains });
  return { domains, invalid };
}

export async function addCustomBlockedDomain(rawEntry) {
  const domain = normalizeDomain(rawEntry);
  if (!domain) {
    return { ok: false, domain: null, error: 'Invalid domain or URL. Enter a domain such as hitv.app or castleapp.com.' };
  }
  const current = await getCustomBlocklist();
  if (current.includes(domain)) {
    return { ok: true, domain, alreadyPresent: true, blocklist: current };
  }
  const next = [...current, domain];
  await chrome.storage.local.set({ tf_custom_blocklist: next });
  return { ok: true, domain, alreadyPresent: false, blocklist: next };
}

export async function removeCustomBlockedDomain(rawEntry) {
  const domain = normalizeDomain(rawEntry) || String(rawEntry || '').trim().toLowerCase();
  const current = await getCustomBlocklist();
  const next = current.filter((d) => d !== domain);
  await chrome.storage.local.set({ tf_custom_blocklist: next });
  return { ok: true, domain, removed: next.length !== current.length, blocklist: next };
}

export async function getDnrSyncStatus() {
  const res = await chrome.storage.local.get('tf_dnr_sync_status');
  return res.tf_dnr_sync_status || null;
}

export async function setDnrSyncStatus(statusObj) {
  await chrome.storage.local.set({ tf_dnr_sync_status: statusObj });
  return statusObj;
}

export async function getEmailStats() {
  const res = await chrome.storage.local.get('tf_email_stats');
  return {
    emailsScanned: 0,
    threatsBlocked: 0,
    emailsMovedToSpam: 0,
    emailsMovedToTrash: 0,
    ...(res.tf_email_stats || {}),
  };
}

export async function incrementEmailStats(partial = {}) {
  const current = await getEmailStats();
  const next = {
    emailsScanned: current.emailsScanned + Number(partial.emailsScanned || 0),
    threatsBlocked: current.threatsBlocked + Number(partial.threatsBlocked || 0),
    emailsMovedToSpam: current.emailsMovedToSpam + Number(partial.emailsMovedToSpam || 0),
    emailsMovedToTrash: current.emailsMovedToTrash + Number(partial.emailsMovedToTrash || 0),
  };
  await chrome.storage.local.set({ tf_email_stats: next });
  return next;
}

export async function clearAllExtensionData() {
  await chrome.storage.local.set({
    tf_url_cache: {},
    tf_scan_history: [],
    tf_blocked_events: [],
    tf_email_alerts: [],
    tf_email_stats: { emailsScanned: 0, threatsBlocked: 0, emailsMovedToSpam: 0, emailsMovedToTrash: 0 },
    tf_tab_status: {},
  });
}
