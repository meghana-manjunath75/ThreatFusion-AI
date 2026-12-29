import { isProtectedFromManualBlock } from '../services/origin_safeguards.js';
import { getBlockedEvents, getSettings, saveSettings } from '../services/storage_service.js';

const themeToggle = document.getElementById('themeToggle');
const protectionToggle = document.getElementById('protectionToggle');
const strictModeToggle = document.getElementById('strictModeToggle');
const backendPill = document.getElementById('backendPill');
const currentUrlEl = document.getElementById('currentUrl');
const classificationEl = document.getElementById('classificationValue');
const predictionEl = document.getElementById('predictionValue');
const blockSourceEl = document.getElementById('blockSourceValue');
const riskEl = document.getElementById('riskValue');
const reasonsBox = document.getElementById('reasonsBox');
const rescanBtn = document.getElementById('rescanBtn');
const openDashboardBtn = document.getElementById('openDashboardBtn');
const markNotLegitBtn = document.getElementById('markNotLegitBtn');
const popupActionStatus = document.getElementById('popupActionStatus');
const recentAlertsList = document.getElementById('recentAlertsList');

let activeTab = null;
let isRescanning = false;
let markBlockArmed = false;
let markBlockArmTimer = null;
let armedTargetUrl = null;

function disarmMarkNotLegitButton() {
  markBlockArmed = false;
  armedTargetUrl = null;
  if (markBlockArmTimer) {
    clearTimeout(markBlockArmTimer);
    markBlockArmTimer = null;
  }
  if (markNotLegitBtn) {
    markNotLegitBtn.classList.remove('btn-danger-armed');
    if (!markNotLegitBtn.disabled) {
      markNotLegitBtn.textContent = 'Mark as Not Legitimate';
    }
  }
}

function updateMarkNotLegitAvailability(targetUrl) {
  if (!markNotLegitBtn) return;
  const guard = isProtectedFromManualBlock(targetUrl || '');
  if (guard.protected) {
    disarmMarkNotLegitButton();
    markNotLegitBtn.disabled = true;
    markNotLegitBtn.textContent = 'Protected Official Site';
    markNotLegitBtn.title = guard.reason || 'This official or loopback host is protected from accidental blocking.';
  } else {
    markNotLegitBtn.disabled = false;
    if (!markBlockArmed) {
      markNotLegitBtn.textContent = 'Mark as Not Legitimate';
    }
    markNotLegitBtn.title = 'Report & block this site before preview (requires 2-step confirmation)';
  }
}

async function getActiveScannableTab() {
  let tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  let candidate = tabs?.[0] || null;
  if (!candidate) {
    tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    candidate = tabs?.[0] || null;
  }
  const candUrl = candidate?.url || candidate?.pendingUrl || '';
  if (!candUrl || candUrl.startsWith('chrome-extension://') || candUrl.startsWith('devtools://')) {
    const normalActive = await chrome.tabs.query({ active: true, windowType: 'normal' });
    const httpActive = normalActive.find((t) => {
      const u = t.url || t.pendingUrl || '';
      return u.startsWith('http://') || u.startsWith('https://');
    });
    if (httpActive) return httpActive;
    const allNormal = await chrome.tabs.query({ windowType: 'normal' });
    const anyHttp = [...allNormal].reverse().find((t) => {
      const u = t.url || t.pendingUrl || '';
      return u.startsWith('http://') || u.startsWith('https://');
    });
    if (anyHttp) return anyHttp;
  }
  return candidate;
}

function sendRuntimeMessage(payload, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error(`Service worker response timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    chrome.runtime.sendMessage(payload, (resp) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message || 'Extension runtime messaging failed.'));
        return;
      }
      resolve(resp);
    });
  });
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme === 'dark' ? 'dark' : 'light');
  themeToggle.textContent = theme === 'dark' ? 'Light' : 'Dark';
}

function renderTabPrediction(data) {
  if (!data) {
    if (classificationEl) {
      classificationEl.textContent = 'NOT SCANNED';
      classificationEl.style.color = 'var(--warn)';
    }
    predictionEl.textContent = 'NOT SCANNED';
    predictionEl.style.color = 'var(--warn)';
    if (blockSourceEl) blockSourceEl.textContent = 'NONE';
    riskEl.textContent = '--';
    reasonsBox.textContent = 'Click Rescan Current Site to analyze this URL.';
    return;
  }

  const isUnavailable = data.status === 'UNAVAILABLE' || data.prediction === 'SCAN FAILED';
  if (isUnavailable) {
    if (classificationEl) {
      classificationEl.textContent = 'SCAN FAILED';
      classificationEl.style.color = 'var(--danger)';
    }
    predictionEl.textContent = 'SCAN FAILED';
    predictionEl.style.color = 'var(--danger)';
    if (blockSourceEl) blockSourceEl.textContent = data.errorCode || 'ERROR';
    riskEl.textContent = '--';
    const detail = data.error || (Array.isArray(data.reasons) && data.reasons[0]) || 'Unable to scan URL.';
    const hint = Array.isArray(data.reasons) && data.reasons[1] ? data.reasons[1] : 'Check backend status and click Rescan Current Site to retry.';
    reasonsBox.textContent = `${detail} — ${hint}`;
    return;
  }

  const isCustomBlock =
    data.status === 'BLOCKED_CUSTOM' ||
    data.user_blocked === true ||
    data.source === 'custom_blocklist' ||
    data.block_source === 'USER_CONFIGURED_BLOCKLIST';

  const classification = isCustomBlock
    ? 'MALICIOUS'
    : String(
        data.classification ||
          (['PHISHING', 'MALICIOUS', 'ATTACK'].includes(String(data.prediction).toUpperCase())
            ? 'MALICIOUS'
            : String(data.prediction).toUpperCase() === 'BENIGN'
            ? 'SAFE'
            : 'UNVERIFIED')
      ).toUpperCase();

  const blockSource = isCustomBlock
    ? 'USER_CONFIGURED_BLOCKLIST'
    : data.block_source || (data.should_block ? 'ML_CLASSIFIER' : 'NONE');

  const hasNumericRisk =
    !isCustomBlock &&
    typeof data.risk_score === 'number' &&
    Number.isFinite(data.risk_score);

  if (classificationEl) {
    classificationEl.textContent = classification;
    classificationEl.style.color = ['MALICIOUS', 'GOVERNMENT_RESTRICTED'].includes(classification)
      ? 'var(--danger)'
      : ['TRUSTED', 'SAFE'].includes(classification)
      ? 'var(--safe)'
      : 'var(--warn)';
  }

  predictionEl.textContent = data.prediction || (isCustomBlock ? 'BLOCKED' : 'NOT SCANNED');
  riskEl.textContent = hasNumericRisk
    ? `${Math.min(100, Math.max(0, Number(data.risk_score))).toFixed(1)}/100`
    : isCustomBlock || data.government_restricted
    ? 'NOT SCORED'
    : '--';
  if (blockSourceEl) {
    blockSourceEl.textContent = blockSource;
  }

  const isThreat =
    ['PHISHING', 'MALICIOUS', 'ATTACK', 'BLOCKED'].includes(String(data.prediction).toUpperCase()) ||
    ['MALICIOUS', 'GOVERNMENT_RESTRICTED'].includes(classification);
  predictionEl.style.color = isThreat
    ? 'var(--danger)'
    : data.prediction === 'BENIGN'
    ? 'var(--safe)'
    : 'var(--warn)';

  const reasons = Array.isArray(data.reasons) ? data.reasons : [];
  const baseText = reasons.length > 0 ? reasons.slice(0, 2).join(' · ') : 'No suspicious indicators detected.';
  reasonsBox.textContent = baseText;
}

async function init() {
  const settings = await getSettings();
  applyTheme(settings.theme);
  protectionToggle.checked = Boolean(settings.protectionEnabled);
  if (strictModeToggle) {
    strictModeToggle.checked = Boolean(settings.strictMode);
  }

  activeTab = await getActiveScannableTab();
  const initialUrl = activeTab?.url || activeTab?.pendingUrl || '';
  currentUrlEl.textContent = initialUrl || 'No active URL';
  updateMarkNotLegitAvailability(initialUrl);

  chrome.runtime.sendMessage({ type: 'TF_GET_HEALTH' }, (resp) => {
    if (chrome.runtime.lastError || !resp?.ok) {
      backendPill.textContent = 'Backend Offline';
      backendPill.className = 'pill pill-danger';
    } else {
      backendPill.textContent = `Backend: ${resp.data?.status || 'healthy'}`;
      backendPill.className = 'pill pill-safe';
    }
  });

  if (activeTab?.id !== undefined) {
    chrome.runtime.sendMessage({ type: 'TF_GET_TAB_STATUS', tabId: activeTab.id }, (resp) => {
      if (resp?.ok) renderTabPrediction(resp.data);
    });
  }

  const blocked = await getBlockedEvents();
  if (blocked.length > 0) {
    recentAlertsList.innerHTML = '';
    for (const item of blocked.slice(0, 5)) {
      const li = document.createElement('li');
      const cls = item.classification || (item.block_source === 'USER_CONFIGURED_BLOCKLIST' ? 'MALICIOUS' : item.prediction);
      const src = item.block_source ? ` [${item.block_source}]` : '';
      const scoreText =
        typeof item.risk_score === 'number' && Number.isFinite(item.risk_score)
          ? `${item.risk_score.toFixed(1)}/100`
          : 'NOT SCORED';
      li.textContent = `${cls}${src} (${scoreText}) — ${item.url}`;
      recentAlertsList.appendChild(li);
    }
  }
}

themeToggle.addEventListener('click', async () => {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  await saveSettings({ theme: next });
});

protectionToggle.addEventListener('change', async () => {
  await saveSettings({ protectionEnabled: protectionToggle.checked });
  chrome.runtime.sendMessage({ type: 'TF_SYNC_DNR_RULES', reason: 'popup_protection_toggle' });
});

if (strictModeToggle) {
  strictModeToggle.addEventListener('change', async () => {
    await saveSettings({ strictMode: strictModeToggle.checked });
    chrome.runtime.sendMessage({ type: 'TF_SYNC_DNR_RULES', reason: 'popup_strict_toggle' });
  });
}

let popupSyncTimer = null;
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'local' || isRescanning) return;
  if (changes.tf_settings || changes.tf_blocked_events || changes.tf_tab_status || changes.tf_dnr_sync_status) {
    clearTimeout(popupSyncTimer);
    popupSyncTimer = setTimeout(() => {
      if (!isRescanning) init();
    }, 80);
  }
});

rescanBtn.addEventListener('click', async () => {
  console.log('[RESCAN] Button clicked');
  isRescanning = true;
  rescanBtn.disabled = true;
  rescanBtn.textContent = 'Scanning...';

  try {
    const tab = (await getActiveScannableTab()) || activeTab;
    activeTab = tab;
    console.log('[RESCAN] Active tab retrieved', { tabId: tab?.id, url: tab?.url || tab?.pendingUrl || null });

    const targetUrl = (tab?.url || tab?.pendingUrl || '').trim();
    currentUrlEl.textContent = targetUrl || 'No active URL';
    console.log('[RESCAN] URL extracted', { url: targetUrl });

    if (!targetUrl) {
      renderTabPrediction({ prediction: 'NOT_SCANNED', risk_score: null, reasons: ['No active tab URL detected.'] });
      console.log('[RESCAN] Classification rendered', { prediction: 'NOT_SCANNED' });
      return;
    }

    console.log('[RESCAN] Sending URL scan request', { url: targetUrl, tabId: tab?.id ?? null });
    const resp = await sendRuntimeMessage({
      type: 'TF_SCAN_URL',
      url: targetUrl,
      tabId: tab?.id ?? null,
      includeExplanation: true,
      forceRescan: true,
      actionType: 'popup_rescan',
    }, 18000);

    console.log('[RESCAN] Backend response received', resp);
    if (resp?.ok && resp.data) {
      renderTabPrediction(resp.data);
      console.log('[RESCAN] Classification rendered', {
        prediction: resp.data.prediction,
        risk_score: resp.data.risk_score,
        status: resp.data.status,
      });
    } else {
      const errData = {
        status: 'UNAVAILABLE',
        prediction: 'SCAN FAILED',
        risk_score: null,
        error: resp?.error || 'Backend unavailable or scan failed.',
        reasons: [resp?.error || 'Backend unavailable or scan failed.', 'Click Rescan Current Site to retry.'],
      };
      renderTabPrediction(errData);
      console.log('[RESCAN] Classification rendered', errData);
    }
  } catch (err) {
    const errData = {
      status: 'UNAVAILABLE',
      prediction: 'SCAN FAILED',
      risk_score: null,
      error: err?.message || 'URL scan request failed.',
      reasons: [err?.message || 'URL scan request failed.', 'Click Rescan Current Site to retry.'],
    };
    renderTabPrediction(errData);
    console.log('[RESCAN] Classification rendered', errData);
  } finally {
    isRescanning = false;
    rescanBtn.disabled = false;
    rescanBtn.textContent = 'Rescan Current Site';
  }
});

openDashboardBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/dashboard.html') });
});

if (markNotLegitBtn) {
  window.addEventListener('blur', disarmMarkNotLegitButton);
  markNotLegitBtn.addEventListener('click', async () => {
    const tab = (await getActiveScannableTab()) || activeTab;
    const targetUrl = (tab?.url || tab?.pendingUrl || '').trim();
    if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) {
      disarmMarkNotLegitButton();
      if (popupActionStatus) popupActionStatus.textContent = 'Open an HTTP/HTTPS website to report it.';
      return;
    }

    const guard = isProtectedFromManualBlock(targetUrl);
    if (guard.protected) {
      updateMarkNotLegitAvailability(targetUrl);
      if (popupActionStatus) popupActionStatus.textContent = guard.reason;
      return;
    }

    // Two-step confirmation to prevent accidental single-click blocking
    if (!markBlockArmed || armedTargetUrl !== targetUrl) {
      markBlockArmed = true;
      armedTargetUrl = targetUrl;
      markNotLegitBtn.textContent = `Confirm Block ${guard.hostname || 'Site'}?`;
      markNotLegitBtn.classList.add('btn-danger-armed');
      if (popupActionStatus) {
        popupActionStatus.textContent = `Click again within 6s to block ${guard.hostname || targetUrl}.`;
      }
      if (markBlockArmTimer) clearTimeout(markBlockArmTimer);
      markBlockArmTimer = setTimeout(() => {
        disarmMarkNotLegitButton();
        if (popupActionStatus && popupActionStatus.textContent.startsWith('Click again within')) {
          popupActionStatus.textContent = 'Block confirmation cancelled.';
        }
      }, 6000);
      return;
    }

    disarmMarkNotLegitButton();
    markNotLegitBtn.disabled = true;
    markNotLegitBtn.textContent = 'Blocking...';
    if (popupActionStatus) popupActionStatus.textContent = '';
    try {
      const resp = await sendRuntimeMessage({
        type: 'TF_MARK_NOT_LEGITIMATE',
        url: targetUrl,
        notes: 'Reported from ThreatFusion popup.',
      });
      if (resp?.ok) {
        if (popupActionStatus) popupActionStatus.textContent = `Blocked ${resp.data?.domain || 'site'} & synced DNR.`;
        if (resp.data?.warningUrl && tab?.id != null) {
          chrome.tabs.update(tab.id, { url: resp.data.warningUrl });
        }
      } else {
        if (popupActionStatus) popupActionStatus.textContent = resp?.error || 'Could not block this URL.';
      }
    } catch (err) {
      if (popupActionStatus) popupActionStatus.textContent = err?.message || 'Action failed.';
    } finally {
      updateMarkNotLegitAvailability(targetUrl);
    }
  });
}

init();
