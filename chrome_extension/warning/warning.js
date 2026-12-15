import { getSettings } from '../services/storage_service.js';

const params = new URLSearchParams(window.location.search);
const blockedDomain = params.get('domain') || '';
const blockedUrl = params.get('url') || (blockedDomain ? `https://${blockedDomain}/` : 'Unknown URL');
const source = params.get('source') || 'ml_classifier';
const prediction = params.get('prediction') || (source === 'custom_blocklist' ? 'BLOCKED' : 'PHISHING');
const riskScore = params.get('risk_score') || '--';
const modelVersion = params.get('model_version') || (source === 'custom_blocklist' ? 'custom_blocklist_v1' : 'url_v2_lr');
const timestamp = params.get('timestamp') || new Date().toISOString();
let reasons = [];
try {
  reasons = JSON.parse(params.get('reasons') || '[]');
} catch {
  reasons = [];
}

if (source === 'custom_blocklist') {
  document.getElementById('headline').textContent = 'Custom Blocklist Domain Blocked';
  document.getElementById('leadText').textContent =
    `ThreatFusion AI blocked navigation to ${blockedDomain || blockedUrl} because it matches your Custom Domain Blocklist (enforced by Chrome DNR).`;
} else {
  document.getElementById('leadText').textContent =
    'ThreatFusion AI intercepted navigation to this destination because the trained ML classifier flagged it as a potential phishing or malicious threat.';
}

document.getElementById('blockedUrl').textContent = blockedUrl;
document.getElementById('prediction').textContent = prediction;
document.getElementById('riskScore').textContent = riskScore !== '--' ? `${Number(riskScore).toFixed(1)}/100` : '--';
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
