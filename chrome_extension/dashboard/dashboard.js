import { validateBackendUrl } from '../services/domain_utils.js';
import {
  clearAllExtensionData,
  getBlockedEvents,
  getCustomBlocklist,
  getEmailAlerts,
  getScanHistory,
  getSettings,
  saveSettings,
} from '../services/storage_service.js';

const themeBtn = document.getElementById('themeBtn');
const refreshBtn = document.getElementById('refreshBtn');
const healthBadge = document.getElementById('healthBadge');

const backendUrlInput = document.getElementById('backendUrlInput');
const apiKeyInput = document.getElementById('apiKeyInput');
const chkProtection = document.getElementById('chkProtection');
const chkStrictMode = document.getElementById('chkStrictMode');
const chkUrl = document.getElementById('chkUrl');
const chkBlock = document.getElementById('chkBlock');
const chkEmailConsent = document.getElementById('chkEmailConsent');
const chkTelemetry = document.getElementById('chkTelemetry');
const settingsStatus = document.getElementById('settingsStatus');

const blocklistDomainInput = document.getElementById('blocklistDomainInput');
const addDomainBtn = document.getElementById('addDomainBtn');
const blocklistStatus = document.getElementById('blocklistStatus');
const blocklistTable = document.getElementById('blocklistTable');
const dnrSyncBadge = document.getElementById('dnrSyncBadge');

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme === 'dark' ? 'dark' : 'light');
  themeBtn.textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
}

function addCell(tr, text, className = '') {
  const td = document.createElement('td');
  td.textContent = text;
  if (className) td.className = className;
  tr.appendChild(td);
  return td;
}

function setStatusMessage(el, text, isError = false) {
  el.textContent = text;
  el.classList.toggle('error', Boolean(isError));
}

function sendRuntimeMessage(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (resp) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
      } else {
        resolve(resp || { ok: false, error: 'No response from service worker' });
      }
    });
  });
}

function renderBlocklist(blocklist, rules, syncStatus, protectionEnabled) {
  const installedIds = new Set((rules || []).map((r) => r.id));
  const domainRuleMap = syncStatus?.domainRuleMap || {};
  const failedSet = new Set(syncStatus?.failedDomains || []);

  if (!protectionEnabled) {
    dnrSyncBadge.textContent = 'Protection Paused (0 Active)';
    dnrSyncBadge.className = 'badge badge-muted';
  } else if (syncStatus?.ok) {
    dnrSyncBadge.textContent = `DNR Verified: ${syncStatus.customRuleCount} Custom Rule(s)`;
    dnrSyncBadge.className = 'badge badge-safe';
  } else if (syncStatus) {
    dnrSyncBadge.textContent = `DNR Sync Error (${syncStatus.errors?.length || 1})`;
    dnrSyncBadge.className = 'badge badge-danger';
  } else {
    dnrSyncBadge.textContent = 'DNR Sync: Pending';
    dnrSyncBadge.className = 'badge badge-muted';
  }

  blocklistTable.innerHTML = '';
  if (!blocklist || blocklist.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.textContent = 'No custom blocked domains configured.';
    td.style.color = 'var(--muted)';
    tr.appendChild(td);
    blocklistTable.appendChild(tr);
    return;
  }

  for (const domain of blocklist) {
    const tr = document.createElement('tr');
    addCell(tr, domain, 'mono');
    addCell(tr, `||${domain}^`, 'mono');

    const mappedIds = domainRuleMap[domain] || [];
    const activeIds = mappedIds.filter((id) => installedIds.has(id));
    addCell(tr, activeIds.length > 0 ? activeIds.join(', ') : '--', 'mono');

    let statusText = 'Pending';
    let badgeClass = 'badge-muted';
    if (!protectionEnabled) {
      statusText = 'Paused';
      badgeClass = 'badge-muted';
    } else if (failedSet.has(domain) || activeIds.length === 0) {
      statusText = 'Missing / Failed';
      badgeClass = 'badge-danger';
    } else {
      statusText = syncStatus?.strictMode ? 'Active (Strict)' : 'Active in DNR';
      badgeClass = 'badge-safe';
    }

    const statusTd = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = `badge ${badgeClass}`;
    badge.textContent = statusText;
    statusTd.appendChild(badge);
    tr.appendChild(statusTd);

    const actionTd = document.createElement('td');
    const removeBtn = document.createElement('button');
    removeBtn.className = 'btn btn-ghost btn-sm';
    removeBtn.textContent = 'Remove';
    removeBtn.dataset.domain = domain;
    removeBtn.addEventListener('click', async () => {
      removeBtn.disabled = true;
      const resp = await sendRuntimeMessage({ type: 'TF_REMOVE_BLOCKED_DOMAIN', domain });
      if (resp.ok) {
        setStatusMessage(
          blocklistStatus,
          `Removed "${domain}". Verified ${resp.data?.syncStatus?.customRuleCount ?? 0} custom DNR rule(s) active.`
        );
      } else {
        setStatusMessage(blocklistStatus, resp.error || `Failed to remove "${domain}".`, true);
      }
      await loadAll();
    });
    actionTd.appendChild(removeBtn);
    tr.appendChild(actionTd);

    blocklistTable.appendChild(tr);
  }
}

async function loadAll() {
  const settings = await getSettings();
  applyTheme(settings.theme);

  if (document.activeElement !== backendUrlInput) {
    backendUrlInput.value = settings.backendUrl;
  }
  if (document.activeElement !== apiKeyInput) {
    apiKeyInput.value = settings.apiKey || '';
  }
  chkProtection.checked = Boolean(settings.protectionEnabled);
  chkStrictMode.checked = Boolean(settings.strictMode);
  chkUrl.checked = Boolean(settings.urlScanningEnabled);
  chkBlock.checked = Boolean(settings.blockMaliciousLinks);
  chkEmailConsent.checked = Boolean(settings.emailScanningConsent);
  chkTelemetry.checked = Boolean(settings.telemetryEnabled);

  const [history, blocked, emails, fallbackBlocklist] = await Promise.all([
    getScanHistory(),
    getBlockedEvents(),
    getEmailAlerts(),
    getCustomBlocklist(),
  ]);

  document.getElementById('kpiScans').textContent = String(history.length);
  document.getElementById('kpiBlocked').textContent = String(blocked.length);
  document.getElementById('kpiEmail').textContent = String(emails.length);

  const blocklistResp = await sendRuntimeMessage({ type: 'TF_GET_BLOCKLIST' });
  if (blocklistResp.ok) {
    const { blocklist, rules, syncStatus } = blocklistResp.data;
    document.getElementById('kpiDnr').textContent = String(rules?.length || 0);
    renderBlocklist(blocklist, rules, syncStatus, Boolean(settings.protectionEnabled));
  } else {
    const dnrResp = await sendRuntimeMessage({ type: 'TF_GET_DNR_RULES' });
    const rules = dnrResp.ok ? dnrResp.data : [];
    document.getElementById('kpiDnr').textContent = String(rules.length);
    renderBlocklist(fallbackBlocklist, rules, dnrResp.syncStatus || null, Boolean(settings.protectionEnabled));
  }

  chrome.runtime.sendMessage({ type: 'TF_GET_HEALTH' }, (resp) => {
    if (chrome.runtime.lastError || !resp?.ok) {
      healthBadge.textContent = 'Backend Unavailable';
      healthBadge.className = 'badge badge-danger';
    } else {
      healthBadge.textContent = `Backend: ${resp.data?.status || 'healthy'}`;
      healthBadge.className = 'badge badge-safe';
    }
  });

  // Blocked table
  const blockedTbody = document.getElementById('blockedTable');
  blockedTbody.innerHTML = '';
  for (const b of blocked.slice(0, 25)) {
    const tr = document.createElement('tr');
    addCell(tr, b.url, 'mono');
    addCell(tr, b.prediction);
    addCell(tr, `${Number(b.risk_score ?? 0).toFixed(1)}/100`);
    addCell(tr, new Date(b.timestamp).toLocaleTimeString());
    blockedTbody.appendChild(tr);
  }

  // Email alerts table
  const emailTbody = document.getElementById('emailTable');
  emailTbody.innerHTML = '';
  for (const e of emails.slice(0, 25)) {
    const tr = document.createElement('tr');
    addCell(tr, e.subjectPreview);
    addCell(tr, e.prediction);
    addCell(tr, `${Number(e.risk_score ?? 0).toFixed(1)}/100`);
    addCell(tr, String(e.suspiciousLinkCount || 0));
    emailTbody.appendChild(tr);
  }

  // History table
  const histTbody = document.getElementById('historyTable');
  histTbody.innerHTML = '';
  for (const h of history.slice(0, 40)) {
    const tr = document.createElement('tr');
    addCell(tr, String(h.module || 'url').toUpperCase());
    addCell(tr, h.url, 'mono');
    addCell(tr, h.prediction);
    addCell(tr, h.risk_score != null ? `${Number(h.risk_score).toFixed(1)}/100` : '--');
    addCell(tr, h.model_version || '--', 'mono');
    addCell(tr, new Date(h.timestamp).toLocaleTimeString());
    histTbody.appendChild(tr);
  }

  // Incidents from unified backend
  const incBox = document.getElementById('incidentsBox');
  chrome.runtime.sendMessage({ type: 'TF_GET_SOC_SUMMARY' }, (resp) => {
    incBox.innerHTML = '';
    if (!resp?.ok) {
      incBox.textContent = 'Connect to ThreatFusion backend to view unified incidents.';
      return;
    }
    const list = resp.data?.incidents || [];
    if (list.length === 0) {
      incBox.textContent = 'No unified incidents recorded yet.';
      return;
    }
    for (const inc of list.slice(0, 15)) {
      const div = document.createElement('div');
      div.className = 'inc-item';
      const title = document.createElement('div');
      title.style.fontWeight = '700';
      title.textContent = `${inc.incident_id} · ${inc.severity} (${inc.risk_score}/100)`;
      const desc = document.createElement('div');
      desc.textContent = inc.summary;
      div.appendChild(title);
      div.appendChild(desc);
      incBox.appendChild(div);
    }
  });
}

async function handleAddDomain() {
  const raw = blocklistDomainInput.value.trim();
  if (!raw) {
    setStatusMessage(blocklistStatus, 'Please enter a domain name (e.g., hitv.app).', true);
    return;
  }
  addDomainBtn.disabled = true;
  const resp = await sendRuntimeMessage({ type: 'TF_ADD_BLOCKED_DOMAIN', domain: raw });
  addDomainBtn.disabled = false;

  if (!resp.ok) {
    setStatusMessage(blocklistStatus, resp.error || 'Failed to add domain to DNR blocklist.', true);
    await loadAll();
    return;
  }

  blocklistDomainInput.value = '';
  const { domain, alreadyPresent, syncStatus } = resp.data;
  const verb = alreadyPresent ? 'already in' : 'added to';
  setStatusMessage(
    blocklistStatus,
    `Domain "${domain}" ${verb} blocklist. Verified ${syncStatus.customRuleCount} active custom DNR rule(s).`
  );
  await loadAll();
}

addDomainBtn.addEventListener('click', handleAddDomain);
blocklistDomainInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    handleAddDomain();
  }
});

themeBtn.addEventListener('click', async () => {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  await saveSettings({ theme: next });
});

refreshBtn.addEventListener('click', loadAll);

document.getElementById('saveSettingsBtn').addEventListener('click', async () => {
  const rawBackendUrl = backendUrlInput.value.trim() || 'http://127.0.0.1:5000';
  const urlCheck = validateBackendUrl(rawBackendUrl);
  if (!urlCheck.ok) {
    setStatusMessage(settingsStatus, urlCheck.error, true);
    return;
  }
  await saveSettings({
    backendUrl: urlCheck.url,
    apiKey: apiKeyInput.value.trim(),
    protectionEnabled: chkProtection.checked,
    strictMode: chkStrictMode.checked,
    urlScanningEnabled: chkUrl.checked,
    blockMaliciousLinks: chkBlock.checked,
    emailScanningConsent: chkEmailConsent.checked,
    telemetryEnabled: chkTelemetry.checked,
  });
  const syncResp = await sendRuntimeMessage({ type: 'TF_SYNC_DNR_RULES', reason: 'save_settings' });
  if (syncResp.ok) {
    const s = syncResp.data.syncStatus;
    setStatusMessage(
      settingsStatus,
      `Settings saved. DNR reconciled (${s.totalRuleCount} total active rule(s): ${s.customRuleCount} custom, ${s.mlRuleCount} ML).`
    );
  } else {
    setStatusMessage(settingsStatus, `Settings saved, but DNR sync reported error: ${syncResp.error}`, true);
  }
  setTimeout(() => { setStatusMessage(settingsStatus, ''); }, 5000);
  await loadAll();
});

document.getElementById('syncDnrBtn').addEventListener('click', async () => {
  const syncResp = await sendRuntimeMessage({ type: 'TF_SYNC_DNR_RULES', reason: 'dashboard_verify' });
  if (syncResp.ok) {
    const s = syncResp.data.syncStatus;
    setStatusMessage(
      settingsStatus,
      `DNR verified: ${s.customRuleCount} custom rule(s), ${s.mlRuleCount} ML rule(s), ${s.totalRuleCount} total.`
    );
  } else {
    setStatusMessage(settingsStatus, `DNR verification failed: ${syncResp.error}`, true);
  }
  await loadAll();
});

document.getElementById('clearRulesBtn').addEventListener('click', async () => {
  const resp = await sendRuntimeMessage({ type: 'TF_CLEAR_DNR_RULES' });
  if (resp.ok) {
    const cleared = resp.data?.cleared ?? 0;
    const kept = resp.data?.syncStatus?.customRuleCount ?? 0;
    setStatusMessage(settingsStatus, `Cleared ${cleared} ML threat rule(s). Preserved ${kept} custom blocklist rule(s).`);
  } else {
    setStatusMessage(settingsStatus, 'Failed to clear ML threat rules.', true);
  }
  await loadAll();
});

document.getElementById('clearDataBtn').addEventListener('click', async () => {
  await clearAllExtensionData();
  setStatusMessage(settingsStatus, 'Cleared local URL cache and extension history (custom blocklist preserved).');
  await loadAll();
});

let storageRefreshTimer = null;
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'local') return;
  const watchedKeys = [
    'tf_settings',
    'tf_custom_blocklist',
    'tf_dnr_sync_status',
    'tf_blocked_events',
    'tf_scan_history',
    'tf_email_alerts',
  ];
  if (watchedKeys.some((k) => k in changes)) {
    clearTimeout(storageRefreshTimer);
    storageRefreshTimer = setTimeout(() => {
      loadAll();
    }, 80);
  }
});

loadAll();
