/**
 * Authoritative Chrome Declarative Net Request (DNR) synchronization manager.
 * Manages non-overlapping rule namespaces:
 * - 10000..19999: Custom Blocklist main_frame redirect rules (priority 100)
 * - 20000..29999: Custom Blocklist Strict Mode subresource block rules (priority 90)
 * - 30000..39999: ML/backend-confirmed malicious URL redirect rules (priority 50)
 */

import {
  allocateDeterministicRuleId,
  buildCustomBlockDnrRules,
  CUSTOM_BLOCK_RULE_ID_MIN,
  ML_THREAT_PRIORITY,
  ML_THREAT_RULE_ID_MAX,
  ML_THREAT_RULE_ID_MIN,
} from '../services/domain_utils.js';
import {
  isLoopbackHost,
  isProtectedCustomBlockEntry,
  isProtectedGoogleExactUrl,
  isStaleProtectedMlRule,
} from '../services/origin_safeguards.js';
import {
  getCustomBlocklist,
  getSettings,
  setDnrSyncStatus,
} from '../services/storage_service.js';

let syncQueue = Promise.resolve();

function enqueueDnrOperation(taskFn) {
  const next = syncQueue.then(taskFn, taskFn);
  syncQueue = next.catch(() => {});
  return next;
}

function sameStringSet(a = [], b = []) {
  const sa = [...new Set(a)].sort();
  const sb = [...new Set(b)].sort();
  return sa.length === sb.length && sa.every((val, idx) => val === sb[idx]);
}

function rulesEquivalent(installed, want) {
  if (!installed || !want) return false;
  if (installed.id !== want.id) return false;
  if (installed.priority !== want.priority) return false;
  if (installed.action?.type !== want.action?.type) return false;
  if (want.action?.type === 'redirect') {
    if (installed.action?.redirect?.url !== want.action?.redirect?.url) return false;
  }
  if ((installed.condition?.urlFilter || '') !== (want.condition?.urlFilter || '')) return false;
  if (!sameStringSet(installed.condition?.requestDomains || [], want.condition?.requestDomains || [])) {
    return false;
  }
  if (!sameStringSet(installed.condition?.resourceTypes || [], want.condition?.resourceTypes || [])) {
    return false;
  }
  return true;
}

function isCustomRuleId(id) {
  return id >= CUSTOM_BLOCK_RULE_ID_MIN && id < ML_THREAT_RULE_ID_MIN;
}

function isMlRuleId(id) {
  return id >= ML_THREAT_RULE_ID_MIN && id <= ML_THREAT_RULE_ID_MAX;
}

/**
 * Authoritatively reconcile Chrome DNR dynamic rules with storage settings and custom blocklist.
 * Always verifies installed rules using chrome.declarativeNetRequest.getDynamicRules().
 */
export function syncDnrRules({ reason = 'manual' } = {}) {
  return enqueueDnrOperation(async () => {
    const [settings, blocklist, existingRules] = await Promise.all([
      getSettings(),
      getCustomBlocklist(),
      chrome.declarativeNetRequest.getDynamicRules(),
    ]);

    const existingById = new Map(existingRules.map((r) => [r.id, r]));
    const existingCustomRules = existingRules.filter((r) => isCustomRuleId(r.id));
    const existingMlRules = existingRules.filter((r) => isMlRuleId(r.id));
    const legacyRules = existingRules.filter((r) => !isCustomRuleId(r.id) && !isMlRuleId(r.id));

    const errors = [];
    const failedDomains = [];
    const prunedProtectedOrigins = [];
    const prunedRuleIds = [];
    let desiredDomains = [];
    let desiredCustomRules = [];
    let domainRuleMap = {};

    if (!settings.protectionEnabled) {
      const removeIds = existingRules.map((r) => r.id);
      if (removeIds.length > 0) {
        try {
          await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: removeIds });
        } catch (err) {
          errors.push(`Failed to clear DNR rules when protection disabled: ${err?.message || err}`);
        }
      }
    } else {
      const safeBlocklist = [];
      for (const entry of blocklist) {
        if (isProtectedCustomBlockEntry(entry)) {
          prunedProtectedOrigins.push(String(entry));
          console.warn(`[ThreatFusion DNR] Skipping protected origin from custom blocklist: ${entry}`);
          continue;
        }
        safeBlocklist.push(entry);
      }

      const built = buildCustomBlockDnrRules(safeBlocklist, {
        getUrlFn: (relPath) => chrome.runtime.getURL(relPath),
        strictMode: Boolean(settings.strictMode),
      });
      desiredDomains = built.domains;
      desiredCustomRules = built.rules;
      domainRuleMap = built.domainRuleMap;

      const desiredById = new Map(desiredCustomRules.map((r) => [r.id, r]));
      const removeRuleIds = [];
      const addRules = [];

      for (const leg of legacyRules) {
        removeRuleIds.push(leg.id);
      }
      if (!settings.blockMaliciousLinks) {
        for (const ml of existingMlRules) {
          removeRuleIds.push(ml.id);
        }
      } else {
        for (const ml of existingMlRules) {
          if (isStaleProtectedMlRule(ml)) {
            removeRuleIds.push(ml.id);
            prunedRuleIds.push(ml.id);
            console.warn(
              `[ThreatFusion DNR] Pruning stale ML rule ${ml.id} for protected origin: ${ml?.condition?.urlFilter}`
            );
          }
        }
      }
      for (const cur of existingCustomRules) {
        const want = desiredById.get(cur.id);
        if (!want || !rulesEquivalent(cur, want)) {
          removeRuleIds.push(cur.id);
          if (!want && (cur?.condition?.requestDomains || []).some((d) => isProtectedCustomBlockEntry(d))) {
            prunedRuleIds.push(cur.id);
            console.warn(
              `[ThreatFusion DNR] Pruning stale custom rule ${cur.id} for protected origin: ${(cur?.condition?.requestDomains || []).join(', ')}`
            );
          }
        }
      }
      for (const want of desiredCustomRules) {
        const cur = existingById.get(want.id);
        if (!cur || !rulesEquivalent(cur, want)) {
          addRules.push(want);
        }
      }

      if (removeRuleIds.length > 0 || addRules.length > 0) {
        try {
          await chrome.declarativeNetRequest.updateDynamicRules({
            removeRuleIds,
            addRules,
          });
        } catch (batchErr) {
          errors.push(`Batch DNR update failed (${batchErr?.message || batchErr}); retrying per rule.`);
          if (removeRuleIds.length > 0) {
            try {
              await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds });
            } catch (remErr) {
              errors.push(`Failed removing obsolete rules: ${remErr?.message || remErr}`);
            }
          }
          for (const rule of addRules) {
            try {
              await chrome.declarativeNetRequest.updateDynamicRules({
                removeRuleIds: [rule.id],
                addRules: [rule],
              });
            } catch (ruleErr) {
              const badDomain = rule?.condition?.requestDomains?.[0] || `rule:${rule.id}`;
              if (!failedDomains.includes(badDomain)) failedDomains.push(badDomain);
              errors.push(`Failed installing rule for ${badDomain}: ${ruleErr?.message || ruleErr}`);
            }
          }
        }
      }
    }

    // Mandatory post-install verification via Chrome DNR API
    const verifiedRules = await chrome.declarativeNetRequest.getDynamicRules();
    const verifiedById = new Map(verifiedRules.map((r) => [r.id, r]));

    for (const domain of desiredDomains) {
      const expectedIds = domainRuleMap[domain] || [];
      for (const id of expectedIds) {
        const installed = verifiedById.get(id);
        const want = desiredCustomRules.find((r) => r.id === id);
        if (!installed || !want || !rulesEquivalent(installed, want)) {
          if (!failedDomains.includes(domain)) failedDomains.push(domain);
          errors.push(`Verification failed for domain "${domain}" (rule ${id} missing or mismatched).`);
        }
      }
    }

    if (!settings.protectionEnabled && verifiedRules.length > 0) {
      errors.push(`Protection is disabled but ${verifiedRules.length} DNR rule(s) remain active.`);
    }

    const customVerifiedCount = verifiedRules.filter((r) => isCustomRuleId(r.id)).length;
    const mlVerifiedCount = verifiedRules.filter((r) => isMlRuleId(r.id)).length;

    const syncStatus = {
      ok: errors.length === 0 && failedDomains.length === 0,
      reason,
      timestamp: new Date().toISOString(),
      protectionEnabled: Boolean(settings.protectionEnabled),
      strictMode: Boolean(settings.strictMode),
      customDomains: desiredDomains,
      domainRuleMap,
      customDomainCount: desiredDomains.length,
      customRuleCount: customVerifiedCount,
      mlRuleCount: mlVerifiedCount,
      totalRuleCount: verifiedRules.length,
      verifiedRuleIds: verifiedRules.map((r) => r.id),
      prunedProtectedOrigins,
      prunedRuleIds,
      failedDomains,
      errors,
    };

    await setDnrSyncStatus(syncStatus);
    return syncStatus;
  });
}

/**
 * Install a dynamic DNR redirect rule for a confirmed ML-detected malicious URL.
 * Uses rule ID range 30000..39999 so it never conflicts with custom blocklist rules.
 */
export function installDynamicBlockRule(targetUrl, metadata = {}) {
  return enqueueDnrOperation(async () => {
    const settings = await getSettings();
    if (!settings.protectionEnabled || !settings.blockMaliciousLinks) {
      return null;
    }

    // Never install ML main_frame redirect rules for exact protected official HTTPS
    // Google/Gmail hosts or loopback hosts (unless confirmed by Safe Browsing or gov order).
    const isAuthoritativeOverride =
      metadata.block_source === 'GOOGLE_SAFE_BROWSING' ||
      metadata.model_version === 'google_safe_browsing_v5' ||
      metadata.threat_intelligence?.source === 'google_safe_browsing_v5' ||
      Boolean(metadata.government_restricted);
    if (!isAuthoritativeOverride) {
      let parsedTarget = null;
      try {
        parsedTarget = new URL(targetUrl);
      } catch {
        parsedTarget = null;
      }
      if (
        isProtectedGoogleExactUrl(targetUrl) ||
        (parsedTarget && isLoopbackHost(parsedTarget.hostname))
      ) {
        console.warn(`[ThreatFusion DNR] Refused ML redirect rule for protected origin: ${targetUrl}`);
        return null;
      }
    }

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const existingMl = existing.filter((r) => isMlRuleId(r.id));
    const existingMatch = existingMl.find((r) => r?.condition?.urlFilter === targetUrl);

    const usedIds = new Set(existingMl.map((r) => r.id));
    if (existingMatch) {
      usedIds.delete(existingMatch.id);
    }

    const ruleId = existingMatch
      ? existingMatch.id
      : allocateDeterministicRuleId(targetUrl, ML_THREAT_RULE_ID_MIN, ML_THREAT_RULE_ID_MAX, usedIds);

    const hasNumericRisk = typeof metadata.risk_score === 'number' && Number.isFinite(metadata.risk_score);
    const warningParams = new URLSearchParams({
      url: targetUrl,
      source: 'ml_classifier',
      classification: metadata.classification || 'MALICIOUS',
      block_source: metadata.block_source || 'ML_CLASSIFIER',
      prediction: metadata.prediction || 'PHISHING',
      risk_score: hasNumericRisk ? String(metadata.risk_score) : 'NOT_SCORED',
      model_version: metadata.model_version || 'url_v2_lr',
      reasons: JSON.stringify((metadata.reasons || []).slice(0, 5)),
      timestamp: metadata.timestamp || new Date().toISOString(),
    });

    const redirectUrl = chrome.runtime.getURL(`warning/warning.html?${warningParams.toString()}`);
    const rule = {
      id: ruleId,
      priority: ML_THREAT_PRIORITY,
      action: {
        type: 'redirect',
        redirect: { url: redirectUrl },
      },
      condition: {
        urlFilter: targetUrl,
        resourceTypes: ['main_frame'],
      },
    };

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [ruleId],
      addRules: [rule],
    });

    const verified = await chrome.declarativeNetRequest.getDynamicRules();
    const found = verified.find((r) => r.id === ruleId);
    if (!found) {
      throw new Error(`DNR verification failed for ML threat rule ${ruleId}`);
    }
    return ruleId;
  });
}

export async function getDynamicBlockRules() {
  return chrome.declarativeNetRequest.getDynamicRules();
}

/**
 * Clear ML-generated threat rules (30000..39999) and legacy rules while
 * preserving active user-blocked custom domain rules (10000..29999).
 */
export async function clearMlDynamicRules() {
  const removedCount = await enqueueDnrOperation(async () => {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const ids = existing.filter((r) => !isCustomRuleId(r.id)).map((r) => r.id);
    if (ids.length > 0) {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
    }
    return ids.length;
  });
  const syncStatus = await syncDnrRules({ reason: 'clear_ml_rules' });
  return { cleared: removedCount, syncStatus };
}

export function clearAllDynamicRules() {
  return enqueueDnrOperation(async () => {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const ids = existing.map((r) => r.id);
    if (ids.length > 0) {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
    }
    return ids.length;
  });
}

/**
 * Optional diagnostic helper using Chrome's testMatchOutcome (available in unpacked/feedback mode).
 */
export async function testDnrMatchOutcome(url, type = 'main_frame') {
  if (typeof chrome.declarativeNetRequest.testMatchOutcome !== 'function') {
    return { supported: false, matchedRules: [] };
  }
  const res = await chrome.declarativeNetRequest.testMatchOutcome({ url, type });
  return { supported: true, matchedRules: res?.matchedRules || [] };
}
