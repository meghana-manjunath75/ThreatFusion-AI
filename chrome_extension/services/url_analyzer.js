/**
 * URL validation, normalization, and cache-aware scanning via Flask backend.
 */

import { explainUrlBackend, verifyUrlBackend } from './api_client.js';
import { getCachedUrlResult, getCustomBlocklist, getSettings, setCachedUrlResult } from './storage_service.js';

const UNSUPPORTED_PROTOCOLS = ['chrome:', 'chrome-extension:', 'edge:', 'about:', 'file:', 'javascript:', 'data:', 'blob:'];

export function isScannableUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (UNSUPPORTED_PROTOCOLS.some((p) => lower.startsWith(p))) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    // Do not scan local ThreatFusion backend/dashboard itself
    if ((parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') && (parsed.port === '5000' || parsed.port === '5173')) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function normalizeUrl(rawUrl) {
  const parsed = new URL(String(rawUrl).trim());
  parsed.hash = '';
  return parsed.toString();
}

export async function analyzeUrlWithCache(rawUrl, { includeExplanation = false, forceRescan = false } = {}) {
  if (!isScannableUrl(rawUrl)) {
    return {
      status: 'UNSUPPORTED',
      url: rawUrl,
      prediction: 'NOT_SCANNED',
      risk_score: null,
      reasons: ['Browser-internal or unsupported URL scheme.'],
    };
  }

  const normalized = normalizeUrl(rawUrl);
  const [settings, customBlocklist] = await Promise.all([getSettings(), getCustomBlocklist()]);
  const cacheKey = `${normalized}|strict:${Boolean(settings.strictMode)}`;

  if (!forceRescan) {
    const cached = await getCachedUrlResult(cacheKey);
    if (cached) {
      return {
        status: 'CACHED',
        url: normalized,
        ...cached,
        fromCache: true,
      };
    }
  }

  const [verifyRes, explanation] = await Promise.all([
    verifyUrlBackend(normalized, {
      customBlocklist,
      strictMode: Boolean(settings.strictMode),
    }),
    includeExplanation ? explainUrlBackend(normalized).catch(() => null) : Promise.resolve(null),
  ]);

  const rawRisk = verifyRes?.risk_score;
  const normalizedRisk =
    typeof rawRisk === 'number' && Number.isFinite(rawRisk)
      ? Math.round(Math.min(100, Math.max(0, rawRisk)) * 100) / 100
      : null;

  const fullResult = {
    ...verifyRes,
    risk_score: normalizedRisk,
    explanation,
  };
  await setCachedUrlResult(cacheKey, fullResult, settings.cacheTtlMinutes || 30);

  return {
    status: 'SCANNED',
    url: normalized,
    ...fullResult,
    fromCache: false,
  };
}
