/**
 * Backend API client for ThreatFusion AI Flask service.
 * Uses configurable backendUrl and optional X-API-Key stored in chrome.storage.local.
 */

import { validateBackendUrl } from './domain_utils.js';
import { getSettings } from './storage_service.js';

async function requestJson(path, options = {}) {
  const settings = await getSettings();
  const validated = validateBackendUrl(settings.backendUrl || 'http://127.0.0.1:5000');
  if (!validated.ok) {
    throw new Error(validated.error);
  }
  const baseUrl = validated.url;
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (settings.apiKey && settings.apiKey.trim()) {
    headers['X-API-Key'] = settings.apiKey.trim();
  }

  const targetUrl = `${baseUrl}${path}`;
  const method = options.method || 'GET';

  const timeoutMs = options.timeoutMs || 12000;
  const startedAt = Date.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(targetUrl, {
      method,
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
      signal: controller.signal,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const elapsedMs = Date.now() - startedAt;
      const baseMsg = data.error || `Backend returned HTTP ${resp.status}`;
      console.warn('[ThreatFusion API] Request failed', {
        method,
        endpoint: targetUrl,
        status: resp.status,
        elapsedMs,
        error: baseMsg,
      });
      const err = new Error(`${baseMsg} (${method} ${targetUrl})`);
      err.status = resp.status;
      err.code = resp.status === 404 ? 'HTTP_404' : `HTTP_${resp.status}`;
      err.endpoint = targetUrl;
      err.method = method;
      err.elapsedMs = elapsedMs;
      throw err;
    }
    return data;
  } catch (err) {
    const elapsedMs = Date.now() - startedAt;
    if (err?.name === 'AbortError') {
      console.warn('[ThreatFusion API] Request timed out', {
        method,
        endpoint: targetUrl,
        timeoutMs,
        elapsedMs,
      });
      const timeoutErr = new Error(`Backend request timed out after ${timeoutMs}ms (${method} ${targetUrl})`);
      timeoutErr.code = 'TIMEOUT';
      timeoutErr.endpoint = targetUrl;
      timeoutErr.method = method;
      timeoutErr.elapsedMs = elapsedMs;
      throw timeoutErr;
    }
    if (!err?.status && (err?.name === 'TypeError' || /fetch|network/i.test(err?.message || ''))) {
      console.warn('[ThreatFusion API] Backend unreachable', {
        method,
        endpoint: targetUrl,
        elapsedMs,
      });
      const offlineErr = new Error(`Backend server unreachable at ${baseUrl} (${method} ${targetUrl})`);
      offlineErr.code = 'OFFLINE';
      offlineErr.endpoint = targetUrl;
      offlineErr.method = method;
      offlineErr.elapsedMs = elapsedMs;
      throw offlineErr;
    }
    throw err;
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkBackendHealth() {
  return requestJson('/api/health', { timeoutMs: 4000 });
}

export async function scanUrlBackend(url) {
  console.log('[RESCAN] Sending URL scan request', { endpoint: '/api/url/scan', method: 'POST', url });
  const data = await requestJson('/api/url/scan', {
    method: 'POST',
    body: { url },
    timeoutMs: 15000,
  });
  console.log('[RESCAN] Backend response received', { endpoint: '/api/url/scan', status: 200, prediction: data?.prediction, risk_score: data?.risk_score });
  return data;
}

export async function verifyUrlBackend(url, { customBlocklist = [], strictMode = false } = {}) {
  console.log('[RESCAN] Sending URL scan request', { endpoint: '/api/url/verify', method: 'POST', url });
  const data = await requestJson('/api/url/verify', {
    method: 'POST',
    body: {
      url,
      custom_blocklist: Array.isArray(customBlocklist) ? customBlocklist : [],
      strict_mode: Boolean(strictMode),
    },
    timeoutMs: 15000,
  });
  console.log('[RESCAN] Backend response received', {
    endpoint: '/api/url/verify',
    status: 200,
    classification: data?.classification,
    prediction: data?.prediction,
    risk_score: data?.risk_score,
  });
  return data;
}

export async function explainUrlBackend(url) {
  return requestJson('/api/explain/url', {
    method: 'POST',
    body: { url },
  });
}

export async function scanEmailBackend({ subject = '', body = '', scanScope = null, timeoutMs = 18000 } = {}) {
  const payload = { subject, body };
  if (scanScope) {
    payload.scan_scope = scanScope;
  }
  return requestJson('/api/email/scan', {
    method: 'POST',
    body: payload,
    timeoutMs,
  });
}

export async function explainEmailBackend({ subject = '', body = '' }) {
  return requestJson('/api/explain/email', {
    method: 'POST',
    body: { subject, body },
  });
}

export async function sendBrowserTelemetry({ url, category, action, prediction, risk_score, model_version }) {
  return requestJson('/api/extension/telemetry', {
    method: 'POST',
    body: { url, category, action, prediction, risk_score, model_version },
  });
}

export async function reportFalsePositiveBackend({ url, notes = '', incident_id = 'EXTENSION-FP', risk_score = null }) {
  return requestJson('/api/extension/false-positive', {
    method: 'POST',
    body: { url, notes, incident_id, risk_score },
  });
}

export async function markNotLegitimateBackend({ url, notes = '', incident_id = 'EXTENSION-NOT-LEGIT' }) {
  return requestJson('/api/extension/mark-not-legitimate', {
    method: 'POST',
    body: { url, notes, incident_id },
  });
}

export async function sendEmailTelemetry({
  message_key = '',
  sender = 'unknown',
  subject = '(No Subject)',
  classification = 'UNVERIFIED',
  action = 'scanned',
  action_status = 'completed',
  risk_score = 0,
  confidence = null,
  indicators = [],
  model_version = 'email_tfidf_lr_v1',
}) {
  return requestJson('/api/extension/email-telemetry', {
    method: 'POST',
    body: {
      message_key,
      sender,
      subject,
      classification,
      action,
      action_status,
      risk_score,
      confidence,
      indicators,
      model_version,
    },
  });
}

export async function fetchIncidentsBackend() {
  return requestJson('/api/intelligence/incidents');
}

export async function fetchOverviewBackend() {
  return requestJson('/api/intelligence/overview');
}
