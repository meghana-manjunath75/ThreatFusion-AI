/**
 * ThreatFusion AI MV3 Background Service Worker.
 * Reconciles Chrome DNR dynamic rules on boot, install, browser startup, and storage changes.
 */

import {
  checkBackendHealth,
  fetchIncidentsBackend,
  fetchOverviewBackend,
  reportFalsePositiveBackend,
} from '../services/api_client.js';
import {
  addCustomBlockedDomain,
  getCustomBlocklist,
  getDnrSyncStatus,
  getSettings,
  getTabStatus,
  removeCustomBlockedDomain,
  saveCustomBlocklist,
} from '../services/storage_service.js';
import { initNavigationMonitor } from './navigation_monitor.js';
import { evaluateEmailPayload, evaluateUrlForTab } from './protection_manager.js';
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
      switch (message?.type) {
        case 'TF_SCAN_URL': {
          const tabId = message.tabId ?? sender?.tab?.id ?? null;
          const res = await evaluateUrlForTab(message.url, tabId, {
            includeExplanation: Boolean(message.includeExplanation),
            actionType: message.actionType || 'link_click',
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_SCAN_EMAIL': {
          const res = await evaluateEmailPayload({
            subject: message.subject || '',
            body: message.body || '',
            links: message.links || [],
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_GET_TAB_STATUS': {
          const tabId = message.tabId ?? sender?.tab?.id;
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
          const syncStatus = await syncDnrRules({ reason: message.reason || 'manual_sync' });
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
          const added = await addCustomBlockedDomain(message.domain);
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
          const removed = await removeCustomBlockedDomain(message.domain);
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
          const saved = await saveCustomBlocklist(message.domains || []);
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
          const match = await testDnrMatchOutcome(message.url, message.resourceType || 'main_frame');
          sendResponse({ ok: true, data: match });
          break;
        }
        case 'TF_REPORT_FP': {
          const res = await reportFalsePositiveBackend({
            url: message.url,
            notes: message.notes || '',
          });
          sendResponse({ ok: true, data: res });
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
