/**
 * WebNavigation listener for pre/post navigation inspection.
 * Custom blocklist domains are primarily blocked synchronously by Chrome DNR rules,
 * while webNavigation provides defense-in-depth tab evaluation and ML threat scanning.
 */

import { getSettings } from '../services/storage_service.js';
import { isScannableUrl } from '../services/url_analyzer.js';
import { evaluateUrlForTab } from './protection_manager.js';

export function initNavigationMonitor() {
  chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (details.frameId !== 0) return;
    if (!isScannableUrl(details.url)) return;

    const settings = await getSettings();
    if (!settings.protectionEnabled) return;

    const res = await evaluateUrlForTab(details.url, details.tabId, {
      includeExplanation: true,
      actionType: 'navigation',
    });

    const shouldRedirect =
      res.isThreat &&
      res.warningUrl &&
      (res.source === 'custom_blocklist' || settings.blockMaliciousLinks);

    if (shouldRedirect) {
      try {
        await chrome.tabs.update(details.tabId, { url: res.warningUrl });
      } catch {
        // Tab closed before redirect
      }
    }
  });
}
