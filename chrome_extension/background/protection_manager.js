/**
 * Central protection coordinator: enforces custom blocklist rules, scans URLs/emails,
 * updates tab badges, installs DNR block rules for confirmed threats, and sends telemetry.
 */

import { sendBrowserTelemetry, sendEmailTelemetry } from '../services/api_client.js';
import {
  assessMlBlockingDecision,
  findMatchingBlockedDomain,
} from '../services/domain_utils.js';
import { analyzeEmailContent } from '../services/email_analyzer.js';
import { isProtectedGoogleExactUrl } from '../services/origin_safeguards.js';
import {
  appendBlockedEvent,
  appendEmailAlert,
  appendScanHistory,
  getCustomBlocklist,
  getSettings,
  incrementEmailStats,
  setTabStatus,
} from '../services/storage_service.js';
import { analyzeUrlWithCache, isScannableUrl } from '../services/url_analyzer.js';
import { installDynamicBlockRule } from './rule_manager.js';

export function buildWarningPageUrl(url, scanResult) {
  const hasNumericRisk = typeof scanResult.risk_score === 'number' && Number.isFinite(scanResult.risk_score);
  const isCustom = scanResult.source === 'custom_blocklist' || scanResult.block_source === 'USER_CONFIGURED_BLOCKLIST';
  const params = new URLSearchParams({
    url,
    domain: scanResult.matchedDomain || '',
    source: scanResult.source || 'ml_classifier',
    classification: scanResult.classification || (isCustom ? 'MALICIOUS' : 'MALICIOUS'),
    block_source: scanResult.block_source || (isCustom ? 'USER_CONFIGURED_BLOCKLIST' : 'ML_CLASSIFIER'),
    prediction: scanResult.prediction || (isCustom ? 'BLOCKED' : 'PHISHING'),
    risk_score: hasNumericRisk ? String(scanResult.risk_score) : 'NOT_SCORED',
    model_version: scanResult.model_version || (isCustom ? 'custom_blocklist_v1' : 'url_v2_lr'),
    reasons: JSON.stringify((scanResult.reasons || []).slice(0, 5)),
    timestamp: scanResult.timestamp || new Date().toISOString(),
  });
  return chrome.runtime.getURL(`warning/warning.html?${params.toString()}`);
}

export async function updateTabBadge(tabId, state) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  try {
    if (state === 'THREAT') {
      await chrome.action.setBadgeText({ tabId, text: '!' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
    } else if (state === 'SAFE') {
      await chrome.action.setBadgeText({ tabId, text: 'OK' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#059669' });
    } else if (state === 'UNAVAILABLE') {
      await chrome.action.setBadgeText({ tabId, text: '?' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
    } else {
      await chrome.action.setBadgeText({ tabId, text: '' });
    }
  } catch {
    // Tab may already be closed
  }
}

export async function evaluateUrlForTab(rawUrl, tabId = null, { includeExplanation = false, forceRescan = false, actionType = 'navigation' } = {}) {
  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    const disabled = { status: 'DISABLED', url: rawUrl, prediction: 'NOT_SCANNED', reasons: ['Browser protection is disabled in settings.'] };
    if (tabId !== null) {
      await setTabStatus(tabId, disabled);
      await updateTabBadge(tabId, 'OFF');
    }
    return disabled;
  }

  if (!isScannableUrl(rawUrl)) {
    const unsupported = { status: 'UNSUPPORTED', url: rawUrl, prediction: 'NOT_SCANNED', reasons: ['Browser-internal or unsupported URL.'] };
    if (tabId !== null) {
      await setTabStatus(tabId, unsupported);
      await updateTabBadge(tabId, 'OFF');
    }
    return unsupported;
  }

  // Authoritative local Custom Blocklist check (independent of backend / ML availability)
  const isProtectedOfficial = isProtectedGoogleExactUrl(rawUrl);
  const blocklist = await getCustomBlocklist();
  const matchedDomain = isProtectedOfficial ? null : findMatchingBlockedDomain(rawUrl, blocklist);
  if (isProtectedOfficial && findMatchingBlockedDomain(rawUrl, blocklist)) {
    console.warn(`[ThreatFusion] Ignored stale custom blocklist entry for protected official origin: ${rawUrl}`);
  }
  if (matchedDomain) {
    const nowIso = new Date().toISOString();
    const record = {
      status: 'BLOCKED_CUSTOM',
      url: rawUrl,
      prediction: 'BLOCKED',
      classification: 'MALICIOUS',
      block_source: 'USER_CONFIGURED_BLOCKLIST',
      blockSource: 'USER_CONFIGURED_BLOCKLIST',
      should_block: true,
      should_warn: false,
      threat_intelligence: {
        available: false,
        matched: false,
        status: 'LOCAL_BLOCKLIST_OVERRIDE',
      },
      risk_score: null,
      confidence: null,
      model_version: settings.strictMode ? 'custom_blocklist_strict_v1' : 'custom_blocklist_v1',
      source: 'custom_blocklist',
      matchedDomain,
      reasons: [`Domain "${matchedDomain}" is explicitly listed in your Custom Blocklist.`],
      timestamp: nowIso,
    };

    if (tabId !== null) {
      await setTabStatus(tabId, record);
      await updateTabBadge(tabId, 'THREAT');
    }

    await appendScanHistory({
      module: 'url',
      url: rawUrl,
      classification: record.classification,
      prediction: record.prediction,
      block_source: record.block_source,
      risk_score: record.risk_score,
      model_version: record.model_version,
      reasons: record.reasons,
      timestamp: nowIso,
    });

    await appendBlockedEvent({
      url: rawUrl,
      classification: record.classification,
      prediction: record.prediction,
      block_source: record.block_source,
      risk_score: record.risk_score,
      model_version: record.model_version,
      reasons: record.reasons,
      timestamp: nowIso,
    });

    if (settings.telemetryEnabled) {
      sendBrowserTelemetry({
        url: rawUrl,
        category: actionType,
        action: 'blocked_custom_domain',
        prediction: record.prediction,
        risk_score: 0,
        model_version: record.model_version,
      }).catch(() => {});
    }

    return { ...record, isThreat: true, warningUrl: buildWarningPageUrl(rawUrl, record) };
  }

  if (!settings.urlScanningEnabled) {
    const disabled = { status: 'DISABLED', url: rawUrl, prediction: 'NOT_SCANNED', reasons: ['Automatic URL scanning is disabled in settings.'] };
    if (tabId !== null) {
      await setTabStatus(tabId, disabled);
      await updateTabBadge(tabId, 'OFF');
    }
    return disabled;
  }

  try {
    const result = await analyzeUrlWithCache(rawUrl, { includeExplanation, forceRescan });
    const mlDecision = assessMlBlockingDecision(result.url, result, settings);
    const isGsbHit =
      result.block_source === 'GOOGLE_SAFE_BROWSING' ||
      result.model_version === 'google_safe_browsing_v5' ||
      result.threat_intelligence?.source === 'google_safe_browsing_v5';
    const bypassMlBlockForProtected =
      isProtectedGoogleExactUrl(result.url) &&
      !isGsbHit &&
      !result.government_restricted;
    const isThreat = bypassMlBlockForProtected ? false : mlDecision.shouldBlock;
    const nowIso = new Date().toISOString();
    const numericRisk =
      typeof result.risk_score === 'number' && Number.isFinite(result.risk_score)
        ? result.risk_score
        : null;
    const record = {
      ...result,
      source: result.user_blocked && !bypassMlBlockForProtected ? 'custom_blocklist' : 'ml_classifier',
      classification: bypassMlBlockForProtected
        ? (mlDecision.classification === 'TRUSTED' ? 'TRUSTED' : 'SAFE')
        : (mlDecision.classification || result.classification || 'UNVERIFIED'),
      prediction: result.prediction || 'UNKNOWN',
      risk_score: numericRisk,
      block_source: bypassMlBlockForProtected ? null : (result.block_source ?? mlDecision.blockSource ?? null),
      should_block: Boolean(isThreat),
      should_warn: bypassMlBlockForProtected ? false : Boolean(result.should_warn ?? mlDecision.shouldWarn),
      threat_intelligence: result.threat_intelligence || { available: false, matched: false, status: 'UNKNOWN' },
      shouldWarn: bypassMlBlockForProtected ? false : Boolean(result.should_warn ?? mlDecision.shouldWarn),
      mlFlagged: mlDecision.mlFlagged,
      timestamp: nowIso,
    };

    if (tabId !== null) {
      await setTabStatus(tabId, record);
      await updateTabBadge(tabId, isThreat ? 'THREAT' : 'SAFE');
    }

    if (!result.fromCache) {
      await appendScanHistory({
        module: 'url',
        url: result.url,
        classification: record.classification,
        prediction: record.prediction,
        block_source: record.block_source,
        risk_score: record.risk_score,
        model_version: record.model_version,
        reasons: result.reasons || [],
        timestamp: nowIso,
      });

      if (settings.telemetryEnabled) {
        sendBrowserTelemetry({
          url: result.url,
          category: actionType,
          action: isThreat ? 'detected_threat' : 'allowed',
          // Never send raw PHISHING on unconfirmed UNVERIFIED/SUSPICIOUS scans; record the verified six-state verdict.
          prediction: isThreat ? result.prediction : record.classification,
          risk_score: record.risk_score ?? 0,
          model_version: result.model_version,
        }).catch(() => {});
      }
    }

    if (isThreat && (settings.blockMaliciousLinks || record.user_blocked || record.government_restricted)) {
      await installDynamicBlockRule(result.url, record).catch(() => {});
      await appendBlockedEvent({
        url: result.url,
        classification: record.classification,
        prediction: record.prediction,
        block_source: record.block_source || 'ML_CLASSIFIER',
        risk_score: record.risk_score,
        model_version: record.model_version,
        reasons: result.reasons || [],
        timestamp: nowIso,
      });
    }

    return { ...record, isThreat, warningUrl: isThreat ? buildWarningPageUrl(result.url, record) : null };
  } catch (err) {
    let diagnosticHint = 'Confirm the ThreatFusion Flask backend is running, then click Rescan Current Site to retry.';
    if (err?.status === 404 || err?.code === 'HTTP_404') {
      diagnosticHint = 'Verify Backend API URL in Dashboard Settings points to the root origin (e.g. http://127.0.0.1:5000) without /api.';
    } else if (err?.code === 'TIMEOUT') {
      diagnosticHint = 'The backend took too long to classify this URL. Click Rescan Current Site to retry.';
    } else if (err?.code === 'OFFLINE') {
      diagnosticHint = 'Start the ThreatFusion backend server (python app.py) and verify the configured URL.';
    }
    const unavailable = {
      status: 'UNAVAILABLE',
      url: rawUrl,
      prediction: 'SCAN FAILED',
      risk_score: null,
      errorCode: err?.code || null,
      httpStatus: err?.status || null,
      endpoint: err?.endpoint || null,
      reasons: [err?.message || 'URL scan request failed.', diagnosticHint],
      error: err?.message || 'URL scan request failed.',
      timestamp: new Date().toISOString(),
    };
    if (tabId !== null) {
      await setTabStatus(tabId, unavailable);
      await updateTabBadge(tabId, 'UNAVAILABLE');
    }
    return unavailable;
  }
}

export async function evaluateEmailPayload({
  messageKey = '',
  sender = null,
  subject = '',
  snippet = '',
  body = '',
  links = [],
  scanScope = 'deep_body',
  includeExplanation = false,
} = {}) {
  const settings = await getSettings();
  const res = await analyzeEmailContent({
    messageKey,
    sender,
    subject,
    snippet,
    body,
    links,
    scanScope,
    includeExplanation,
  });
  const nowIso = new Date().toISOString();
  const cls = String(res.classification || 'UNVERIFIED').toUpperCase();
  const isThreat = ['PHISHING', 'MALICIOUS'].includes(cls) || ['PHISHING', 'MALICIOUS'].includes(String(res.emailResult?.prediction || '').toUpperCase());
  const suspiciousLinks = res.suspiciousLinks || [];

  if (res.emailResult || res.classification) {
    if (isThreat || suspiciousLinks.length > 0) {
      await appendEmailAlert({
        subjectPreview: subject || 'Gmail Message',
        prediction: res.emailCategory || res.prediction || cls,
        risk_score: res.risk_score ?? res.emailResult?.risk_score ?? null,
        model_version: res.emailResult?.model_version || 'email_tfidf_lr_v1',
        suspiciousLinkCount: suspiciousLinks.length,
        reasons: res.reasons || res.emailResult?.reasons || [],
        timestamp: nowIso,
      });
    }
    if (res.scanScope === 'deep_body' || isThreat) {
      await appendScanHistory({
        module: 'email',
        url: `Gmail: ${(subject || 'Message').slice(0, 50)}`,
        classification: cls,
        prediction: res.emailCategory || res.prediction || cls,
        risk_score: res.risk_score ?? res.emailResult?.risk_score ?? null,
        model_version: res.emailResult?.model_version || 'email_tfidf_lr_v1',
        reasons: res.reasons || res.emailResult?.reasons || [],
        timestamp: nowIso,
      });
    }
    if (settings.telemetryEnabled && (res.scanScope === 'deep_body' || isThreat) && cls !== 'SCAN_UNAVAILABLE') {
      sendEmailTelemetry({
        message_key: messageKey,
        sender: res.senderEmail || res.senderDisplay || 'unknown',
        subject: res.subjectPreview || subject || '(No Subject)',
        classification: res.emailCategory || cls,
        action: 'scanned',
        action_status: 'completed',
        risk_score: typeof res.risk_score === 'number' ? res.risk_score : 0,
        confidence: typeof res.confidence === 'number' ? res.confidence : null,
        indicators: (res.reasons || []).slice(0, 5),
        model_version: res.emailResult?.model_version || 'email_tfidf_lr_v1',
      }).catch(() => {});
    }
  }

  return res;
}

export async function recordEmailMovedToSpam() {
  return incrementEmailStats({ emailsMovedToSpam: 1 });
}

export async function recordEmailMovedToTrash() {
  return incrementEmailStats({ emailsMovedToTrash: 1 });
}
