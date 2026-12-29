/**
 * ThreatFusion AI MV3 Background Service Worker.
 * Reconciles Chrome DNR dynamic rules on boot, install, browser startup, and storage changes.
 */

import {
  checkBackendHealth,
  fetchIncidentsBackend,
  fetchOverviewBackend,
  markNotLegitimateBackend,
  reportFalsePositiveBackend,
  sendEmailTelemetry,
} from '../services/api_client.js';
import { authorizeAndValidateMessage } from '../services/message_security.js';
import { isProtectedFromManualBlock } from '../services/origin_safeguards.js';
import {
  addCustomBlockedDomain,
  getCustomBlocklist,
  getDnrSyncStatus,
  getSettings,
  getTabStatus,
  removeCustomBlockedDomain,
  saveCustomBlocklist,
  saveSettings,
} from '../services/storage_service.js';
import { initNavigationMonitor } from './navigation_monitor.js';
import {
  buildWarningPageUrl,
  evaluateEmailPayload,
  evaluateUrlForTab,
  recordEmailMovedToSpam,
  recordEmailMovedToTrash,
} from './protection_manager.js';
import {
  clearMlDynamicRules,
  getDynamicBlockRules,
  syncDnrRules,
  testDnrMatchOutcome,
} from './rule_manager.js';

initNavigationMonitor();

// Reconcile DNR rules whenever the MV3 service worker wakes up
syncDnrRules({ reason: 'worker_boot' }).catch(() => {});

chrome.runtime.onInstalled.addListener(async (details) => {
  await getSettings();
  await getCustomBlocklist();
  await syncDnrRules({ reason: `onInstalled:${details?.reason || 'unknown'}` });
});

chrome.runtime.onStartup.addListener(async () => {
  await getSettings();
  await getCustomBlocklist();
  await syncDnrRules({ reason: 'onStartup' });
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'local') return;
  if (changes.tf_custom_blocklist || changes.tf_settings) {
    syncDnrRules({ reason: 'storage_changed' }).catch(() => {});
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      const auth = authorizeAndValidateMessage(message, sender, chrome.runtime.id);
      if (!auth.ok) {
        sendResponse({ ok: false, code: auth.code, error: auth.error });
        return;
      }
      const { sanitized } = auth;

      switch (message.type.trim()) {
        case 'TF_SCAN_URL': {
          const res = await evaluateUrlForTab(sanitized.url, sanitized.tabId, {
            includeExplanation: sanitized.includeExplanation,
            forceRescan: sanitized.forceRescan,
            actionType: sanitized.actionType,
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_SCAN_EMAIL': {
          const res = await evaluateEmailPayload({
            messageKey: sanitized.messageKey,
            sender: sanitized.sender,
            subject: sanitized.subject,
            snippet: sanitized.snippet,
            body: sanitized.body,
            links: sanitized.links,
            scanScope: sanitized.scanScope,
            includeExplanation: sanitized.includeExplanation,
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_GET_EMAIL_SETTINGS': {
          const s = await getSettings();
          // Never expose apiKey or backendUrl to content scripts
          sendResponse({
            ok: true,
            data: {
              protectionEnabled: Boolean(s.protectionEnabled),
              emailScanningConsent: Boolean(s.emailScanningConsent),
              autoInboxScanEnabled: Boolean(s.autoInboxScanEnabled),
              preOpenProtectionEnabled: Boolean(s.preOpenProtectionEnabled),
              suspiciousEmailWarningsEnabled: Boolean(s.suspiciousEmailWarningsEnabled),
              theme: s.theme === 'light' ? 'light' : 'dark',
            },
          });
          break;
        }
        case 'TF_ENABLE_EMAIL_CONSENT': {
          const updated = await saveSettings({ emailScanningConsent: true });
          sendResponse({
            ok: true,
            data: { emailScanningConsent: Boolean(updated.emailScanningConsent) },
          });
          break;
        }
        case 'TF_EMAIL_MOVED_TO_SPAM':
        case 'TF_EMAIL_MOVED_TO_TRASH': {
          const isTrash = message.type.trim() === 'TF_EMAIL_MOVED_TO_TRASH';
          const action = isTrash ? 'moved_to_trash' : 'moved_to_spam';
          if (isTrash) {
            await recordEmailMovedToTrash();
          } else {
            await recordEmailMovedToSpam();
          }
          const s = await getSettings();
          if (s.telemetryEnabled) {
            sendEmailTelemetry({
              message_key: sanitized.messageKey,
              sender: sanitized.sender,
              subject: sanitized.subject,
              classification: sanitized.classification,
              action,
              action_status: sanitized.actionStatus,
              risk_score: sanitized.risk_score,
            }).catch(() => {});
          }
          sendResponse({ ok: true, data: { action, status: 'recorded' } });
          break;
        }
        case 'TF_GET_TAB_STATUS': {
          const tabId = sanitized.tabId ?? sender?.tab?.id;
          const status = tabId !== undefined ? await getTabStatus(tabId) : null;
          sendResponse({ ok: true, data: status });
          break;
        }
        case 'TF_GET_HEALTH': {
          const health = await checkBackendHealth();
          sendResponse({ ok: true, data: health });
          break;
        }
        case 'TF_GET_DNR_RULES': {
          const [rules, syncStatus] = await Promise.all([
            getDynamicBlockRules(),
            getDnrSyncStatus(),
          ]);
          sendResponse({ ok: true, data: rules, syncStatus });
          break;
        }
        case 'TF_CLEAR_DNR_RULES': {
          const res = await clearMlDynamicRules();
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_SYNC_DNR_RULES': {
          const syncStatus = await syncDnrRules({ reason: sanitized.reason });
          const rules = await getDynamicBlockRules();
          sendResponse({ ok: syncStatus.ok, data: { syncStatus, rules }, error: syncStatus.errors.join('; ') || undefined });
          break;
        }
        case 'TF_GET_BLOCKLIST': {
          const [blocklist, rules, syncStatus] = await Promise.all([
            getCustomBlocklist(),
            getDynamicBlockRules(),
            getDnrSyncStatus(),
          ]);
          sendResponse({ ok: true, data: { blocklist, rules, syncStatus } });
          break;
        }
        case 'TF_ADD_BLOCKED_DOMAIN': {
          const guard = isProtectedFromManualBlock(sanitized.domain);
          if (guard.protected) {
            sendResponse({ ok: false, error: guard.reason, protectedOrigin: true });
            break;
          }
          const added = await addCustomBlockedDomain(sanitized.domain);
          if (!added.ok) {
            sendResponse({ ok: false, error: added.error });
            break;
          }
          const syncStatus = await syncDnrRules({ reason: 'add_blocked_domain' });
          const rules = await getDynamicBlockRules();
          sendResponse({
            ok: syncStatus.ok,
            data: {
              domain: added.domain,
              alreadyPresent: added.alreadyPresent,
              blocklist: added.blocklist,
              syncStatus,
              rules,
            },
            error: syncStatus.ok ? undefined : syncStatus.errors.join('; '),
          });
          break;
        }
        case 'TF_REMOVE_BLOCKED_DOMAIN': {
          const removed = await removeCustomBlockedDomain(sanitized.domain);
          const syncStatus = await syncDnrRules({ reason: 'remove_blocked_domain' });
          const rules = await getDynamicBlockRules();
          sendResponse({
            ok: syncStatus.ok,
            data: {
              domain: removed.domain,
              removed: removed.removed,
              blocklist: removed.blocklist,
              syncStatus,
              rules,
            },
            error: syncStatus.ok ? undefined : syncStatus.errors.join('; '),
          });
          break;
        }
        case 'TF_SET_BLOCKLIST': {
          const saved = await saveCustomBlocklist(sanitized.domains);
          const syncStatus = await syncDnrRules({ reason: 'set_blocklist' });
          const rules = await getDynamicBlockRules();
          sendResponse({
            ok: syncStatus.ok,
            data: {
              blocklist: saved.domains,
              invalid: saved.invalid,
              syncStatus,
              rules,
            },
            error: syncStatus.ok ? undefined : syncStatus.errors.join('; '),
          });
          break;
        }
        case 'TF_TEST_DNR_MATCH': {
          const match = await testDnrMatchOutcome(sanitized.url, sanitized.resourceType);
          sendResponse({ ok: true, data: match });
          break;
        }
        case 'TF_REPORT_FP': {
          const res = await reportFalsePositiveBackend({
            url: sanitized.url,
            notes: sanitized.notes,
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_MARK_NOT_LEGITIMATE': {
          const guard = isProtectedFromManualBlock(sanitized.url);
          if (guard.protected) {
            sendResponse({
              ok: false,
              protectedOrigin: true,
              data: { domain: guard.hostname },
              error: guard.reason,
            });
            break;
          }
          const added = await addCustomBlockedDomain(sanitized.url);
          let syncStatus = null;
          if (added.ok) {
            syncStatus = await syncDnrRules({ reason: 'mark_not_legitimate' });
          }
          let backendRes = null;
          try {
            backendRes = await markNotLegitimateBackend({
              url: sanitized.url,
              notes: sanitized.notes,
            });
          } catch {
            backendRes = null;
          }
          const warningUrl = added.ok
            ? buildWarningPageUrl(sanitized.url, {
                source: 'custom_blocklist',
                classification: 'MALICIOUS',
                block_source: 'USER_CONFIGURED_BLOCKLIST',
                prediction: 'BLOCKED',
                risk_score: 100,
                matchedDomain: added.domain,
                reasons: ['Marked as Not Legitimate by user and added to Custom Blocklist.'],
              })
            : null;
          sendResponse({
            ok: Boolean(added.ok),
            data: { domain: added.domain, syncStatus, backend: backendRes, warningUrl },
            error: added.ok ? undefined : added.error,
          });
          break;
        }
        case 'TF_GET_SOC_SUMMARY': {
          const [overview, incidents] = await Promise.all([
            fetchOverviewBackend(),
            fetchIncidentsBackend(),
          ]);
          sendResponse({ ok: true, data: { overview, incidents: incidents.incidents || [] } });
          break;
        }
        default:
          sendResponse({ ok: false, error: `Unknown message type: ${message?.type}` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || 'Service worker error' });
    }
  })();
  return true; // Keep message channel open for async response
});
