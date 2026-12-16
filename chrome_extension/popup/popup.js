import { getBlockedEvents, getSettings, saveSettings } from '../services/storage_service.js';

const themeToggle = document.getElementById('themeToggle');
const protectionToggle = document.getElementById('protectionToggle');
const strictModeToggle = document.getElementById('strictModeToggle');
const backendPill = document.getElementById('backendPill');
const currentUrlEl = document.getElementById('currentUrl');
const predictionEl = document.getElementById('predictionValue');
const riskEl = document.getElementById('riskValue');
const reasonsBox = document.getElementById('reasonsBox');
const rescanBtn = document.getElementById('rescanBtn');
const openDashboardBtn = document.getElementById('openDashboardBtn');
const recentAlertsList = document.getElementById('recentAlertsList');

let activeTab = null;
let isRescanning = false;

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
    predictionEl.textContent = 'NOT SCANNED';
    predictionEl.style.color = 'var(--warn)';
    riskEl.textContent = '--';
    reasonsBox.textContent = 'Click Rescan Current Site to analyze this URL.';
    return;
  }

  const isUnavailable = data.status === 'UNAVAILABLE' || data.prediction === 'SCAN FAILED';
  if (isUnavailable) {
    predictionEl.textContent = 'SCAN FAILED';
    predictionEl.style.color = 'var(--danger)';
    riskEl.textContent = '--';
    const detail = data.error || (Array.isArray(data.reasons) && data.reasons[0]) || 'Unable to scan URL.';
    const hint = Array.isArray(data.reasons) && data.reasons[1] ? data.reasons[1] : 'Check backend status and click Rescan Current Site to retry.';
    reasonsBox.textContent = `${detail} — ${hint}`;
    return;
  }

  predictionEl.textContent = data.prediction || 'NOT SCANNED';
  riskEl.textContent = data.risk_score !== null && data.risk_score !== undefined ? `${Number(data.risk_score).toFixed(1)}/100` : '--';

  const isThreat = ['PHISHING', 'MALICIOUS', 'ATTACK', 'BLOCKED'].includes(String(data.prediction).toUpperCase());
  predictionEl.style.color = isThreat
    ? 'var(--danger)'
    : data.prediction === 'BENIGN'
    ? 'var(--safe)'
    : 'var(--warn)';

  const reasons = Array.isArray(data.reasons) ? data.reasons : [];
  const baseText = reasons.length > 0 ? reasons.slice(0, 2).join(' · ') : 'No suspicious indicators detected.';
  reasonsBox.textContent = data.classification ? `[${data.classification}] ${baseText}` : baseText;
}

async function init() {
  const settings = await getSettings();
  applyTheme(settings.theme);
  protectionToggle.checked = Boolean(settings.protectionEnabled);
  if (strictModeToggle) {
    strictModeToggle.checked = Boolean(settings.strictMode);
  }

  activeTab = await getActiveScannableTab();
  currentUrlEl.textContent = activeTab?.url || activeTab?.pendingUrl || 'No active URL';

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
      li.textContent = `${item.prediction} (${Number(item.risk_score ?? 0).toFixed(0)}/100) — ${item.url}`;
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

init();
