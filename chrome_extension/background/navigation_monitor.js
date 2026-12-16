/**
 * WebNavigation listener for pre/post navigation and HTTP redirect chain inspection.
 * Custom blocklist domains are primarily blocked synchronously by Chrome DNR rules,
 * while onBeforeNavigate + onCommitted inspect initial destinations and server/client
 * redirect hops (e.g. 301/302/307/308) before a malicious page persists.
 */

import { getSettings } from '../services/storage_service.js';
import { isScannableUrl } from '../services/url_analyzer.js';
import { evaluateUrlForTab } from './protection_manager.js';

const recentTabNavs = new Map();
const DEDUPE_WINDOW_MS = 5000;

async function inspectNavigationTarget(tabId, rawUrl, actionType) {
  if (!isScannableUrl(rawUrl)) return;

  const settings = await getSettings();
  if (!settings.protectionEnabled) return;

  const res = await evaluateUrlForTab(rawUrl, tabId, {
    includeExplanation: true,
    actionType,
  });

  const shouldRedirect =
    res.isThreat &&
    res.warningUrl &&
    (res.source === 'custom_blocklist' || settings.blockMaliciousLinks);

  if (shouldRedirect) {
    try {
      await chrome.tabs.update(tabId, { url: res.warningUrl });
    } catch {
      // Tab closed before redirect
    }
  }
}

function recordRecentNav(tabId, url) {
  if (recentTabNavs.size > 200) {
    const firstKey = recentTabNavs.keys().next().value;
    if (firstKey !== undefined) recentTabNavs.delete(firstKey);
  }
  recentTabNavs.set(tabId, { url, ts: Date.now() });
}

export function initNavigationMonitor() {
  chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (details.frameId !== 0) return;
    if (!isScannableUrl(details.url)) return;
    recordRecentNav(details.tabId, details.url);
    await inspectNavigationTarget(details.tabId, details.url, 'navigation');
  });

  chrome.webNavigation.onCommitted?.addListener(async (details) => {
    if (details.frameId !== 0) return;
    if (!isScannableUrl(details.url)) return;

    const qualifiers = Array.isArray(details.transitionQualifiers) ? details.transitionQualifiers : [];
    const isRedirect = qualifiers.includes('server_redirect') || qualifiers.includes('client_redirect');
    const prev = recentTabNavs.get(details.tabId);
    const sameRecentUrl = prev && prev.url === details.url && Date.now() - prev.ts < DEDUPE_WINDOW_MS;

    if (sameRecentUrl && !isRedirect) return;
    if (sameRecentUrl) return;

    recordRecentNav(details.tabId, details.url);
    await inspectNavigationTarget(details.tabId, details.url, isRedirect ? 'redirect_committed' : 'committed');
  });

  chrome.tabs?.onRemoved?.addListener((tabId) => {
    recentTabNavs.delete(tabId);
  });
}
