export const ACCENT_PRESETS = [
  { name: 'Enterprise Sapphire', primary: '#1d4ed8', secondary: '#0284c7' },
  { name: 'Cyber Teal', primary: '#0f766e', secondary: '#0284c7' },
  { name: 'Cobalt Cyan', primary: '#0369a1', secondary: '#2563eb' },
  { name: 'Indigo Defense', primary: '#4338ca', secondary: '#0284c7' },
  { name: 'Emerald Ops', primary: '#047857', secondary: '#0891b2' },
];

export const LIGHT_SURFACES = [
  { id: 'cool-white', label: 'Cool Alabaster', canvas: '#f6f8fc', card: '#ffffff' },
  { id: 'warm-white', label: 'Warm Ivory', canvas: '#f8f7f3', card: '#ffffff' },
  { id: 'crisp-slate', label: 'Crisp Pearl', canvas: '#eef3f9', card: '#ffffff' },
];

export const DARK_SURFACES = [
  { id: 'obsidian', label: 'Obsidian Navy', canvas: '#060b16', card: '#0f172a' },
  { id: 'charcoal', label: 'Deep Carbon', canvas: '#090c12', card: '#141923' },
  { id: 'midnight', label: 'Midnight Slate', canvas: '#08101f', card: '#111d34' },
];

export function parseHex(hex) {
  if (typeof hex !== 'string') return null;
  const clean = hex.trim().replace(/^#/, '');
  if (/^[0-9a-fA-F]{6}$/.test(clean)) {
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16),
    ];
  }
  return null;
}

function toHex(rgb) {
  return (
    '#' +
    rgb
      .map((c) => Math.max(0, Math.min(255, Math.round(c))).toString(16).padStart(2, '0'))
      .join('')
  );
}

function channelLuminance(v) {
  const s = v / 255;
  return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
}

export function getRelativeLuminance(hex) {
  const rgb = parseHex(hex);
  if (!rgb) return 0.5;
  const [r, g, b] = rgb.map(channelLuminance);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function getContrastRatio(hexA, hexB) {
  const lumA = getRelativeLuminance(hexA);
  const lumB = getRelativeLuminance(hexB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

export function getReadableOnColor(bgHex) {
  const whiteRatio = getContrastRatio(bgHex, '#ffffff');
  const darkRatio = getContrastRatio(bgHex, '#0b1220');
  return whiteRatio >= darkRatio ? '#ffffff' : '#0b1220';
}

/**
 * Ensures an accent ink token achieves at least `targetRatio` against `surfaceHex`
 * by blending incrementally toward light (on dark surfaces) or dark (on light surfaces).
 */
export function ensureReadableAccentInk(accentHex, surfaceHex, isDarkMode, targetRatio = 4.6) {
  if (getContrastRatio(accentHex, surfaceHex) >= targetRatio) {
    return accentHex;
  }
  const baseRgb = parseHex(accentHex);
  if (!baseRgb) return isDarkMode ? '#60a5fa' : '#1d4ed8';
  const targetRgb = isDarkMode ? [240, 246, 255] : [11, 18, 32];

  for (let step = 1; step <= 20; step += 1) {
    const t = step / 20;
    const candidate = toHex([
      baseRgb[0] + (targetRgb[0] - baseRgb[0]) * t,
      baseRgb[1] + (targetRgb[1] - baseRgb[1]) * t,
      baseRgb[2] + (targetRgb[2] - baseRgb[2]) * t,
    ]);
    if (getContrastRatio(candidate, surfaceHex) >= targetRatio) {
      return candidate;
    }
  }
  return toHex(targetRgb);
}
