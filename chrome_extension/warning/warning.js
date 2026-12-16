import { getSettings } from '../services/storage_service.js';

const params = new URLSearchParams(window.location.search);
const blockedDomain = params.get('domain') || '';
const blockedUrl = params.get('url') || (blockedDomain ? `https://${blockedDomain}/` : 'Unknown URL');
const source = params.get('source') || 'ml_classifier';
const isCustomBlocklist = source === 'custom_blocklist' || params.get('block_source') === 'USER_CONFIGURED_BLOCKLIST';
const classification =
  params.get('classification') ||
  (isCustomBlocklist ? 'MALICIOUS' : source === 'government_restricted' ? 'GOVERNMENT_RESTRICTED' : 'MALICIOUS');
const blockSource =
  params.get('block_source') ||
  (isCustomBlocklist ? 'USER_CONFIGURED_BLOCKLIST' : source === 'government_restricted' ? 'GOVERNMENT_RESTRICTED' : 'ML_CLASSIFIER');
const prediction = params.get('prediction') || (isCustomBlocklist ? 'BLOCKED' : 'PHISHING');
const rawRiskScore = params.get('risk_score');
const parsedNumericRisk =
  rawRiskScore !== null &&
  rawRiskScore !== '' &&
  rawRiskScore !== '--' &&
  rawRiskScore !== 'NOT_SCORED' &&
  rawRiskScore !== 'NOT SCORED' &&
  Number.isFinite(Number(rawRiskScore))
    ? Math.min(100, Math.max(0, Number(rawRiskScore)))
    : null;
const modelVersion = params.get('model_version') || (isCustomBlocklist ? 'custom_blocklist_v1' : 'url_v2_lr');
const timestamp = params.get('timestamp') || new Date().toISOString();
let reasons = [];
try {
  reasons = JSON.parse(params.get('reasons') || '[]');
} catch {
  reasons = [];
}

if (isCustomBlocklist) {
  document.getElementById('headline').textContent = 'Custom Blocklist Domain Blocked';
  document.getElementById('leadText').textContent =
    `ThreatFusion AI blocked navigation to ${blockedDomain || blockedUrl} because it matches your Custom Domain Blocklist (enforced by Chrome DNR).`;
} else if (classification === 'GOVERNMENT_RESTRICTED') {
  document.getElementById('headline').textContent = 'Restricted Website Blocked';
  document.getElementById('leadText').textContent =
    `ThreatFusion AI blocked navigation to ${blockedDomain || blockedUrl} under configured restriction rules.`;
} else {
  document.getElementById('leadText').textContent =
    'ThreatFusion AI intercepted navigation to this destination because the trained ML classifier flagged it as a potential phishing or malicious threat.';
}

document.getElementById('blockedUrl').textContent = blockedUrl;
document.getElementById('classification').textContent = classification;
document.getElementById('prediction').textContent = prediction;
document.getElementById('blockSource').textContent = blockSource;
document.getElementById('riskScore').textContent =
  parsedNumericRisk !== null ? `${parsedNumericRisk.toFixed(1)}/100` : 'NOT SCORED';
document.getElementById('modelVersion').textContent = modelVersion;
document.getElementById('scanTimestamp').textContent = new Date(timestamp).toLocaleString();

const reasonsList = document.getElementById('reasonsList');
if (reasons.length === 0) {
  const li = document.createElement('li');
  li.textContent = 'Flagged by ThreatFusion AI URL lexical classifier.';
  reasonsList.appendChild(li);
} else {
  for (const r of reasons) {
    const li = document.createElement('li');
    li.textContent = String(r);
    reasonsList.appendChild(li);
  }
}

getSettings().then((s) => {
  document.documentElement.setAttribute('data-theme', s.theme === 'dark' ? 'dark' : 'light');
});

document.getElementById('returnBtn').addEventListener('click', () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.location.replace('about:blank');
  }
});

document.getElementById('detailsBtn').addEventListener('click', () => {
  document.getElementById('detailsPanel').classList.toggle('hidden');
});

const fpBtn = document.getElementById('fpBtn');
const fpStatus = document.getElementById('fpStatus');
fpBtn.addEventListener('click', () => {
  fpBtn.disabled = true;
  fpStatus.textContent = 'Submitting false-positive report to ThreatFusion backend...';
  chrome.runtime.sendMessage(
    { type: 'TF_REPORT_FP', url: blockedUrl, notes: 'User reported false positive from warning page.' },
    (resp) => {
      if (resp?.ok) {
        fpStatus.textContent = 'False-positive report saved. The block remains active until reviewed.';
      } else {
        fpStatus.textContent = `Could not submit report: ${resp?.error || 'Backend unavailable'}`;
        fpBtn.disabled = false;
      }
    }
  );
});
