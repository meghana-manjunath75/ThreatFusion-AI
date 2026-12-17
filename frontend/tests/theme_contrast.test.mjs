import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ACCENT_PRESETS,
  DARK_SURFACES,
  LIGHT_SURFACES,
  ensureReadableAccentInk,
  getContrastRatio,
  getReadableOnColor,
} from '../src/utils/themeContrast.js';

test('all accent presets satisfy WCAG AA contrast across light and dark surface presets', () => {
  for (const preset of ACCENT_PRESETS) {
    const buttonInk = getReadableOnColor(preset.primary);
    const buttonRatio = getContrastRatio(preset.primary, buttonInk);
    assert.ok(
      buttonRatio >= 4.5,
      `${preset.name} button contrast ${buttonRatio.toFixed(2)} is below 4.5:1`
    );

    for (const surface of LIGHT_SURFACES) {
      const ink = ensureReadableAccentInk(preset.primary, surface.card, false);
      const ratio = getContrastRatio(ink, surface.card);
      assert.ok(
        ratio >= 4.5,
        `${preset.name} on light ${surface.id} ratio ${ratio.toFixed(2)} is below 4.5:1`
      );
    }

    for (const surface of DARK_SURFACES) {
      const ink = ensureReadableAccentInk(preset.primary, surface.card, true);
      const ratio = getContrastRatio(ink, surface.card);
      assert.ok(
        ratio >= 4.5,
        `${preset.name} on dark ${surface.id} ratio ${ratio.toFixed(2)} is below 4.5:1`
      );
    }
  }
});

test('getReadableOnColor chooses dark ink for bright yellow custom accent', () => {
  assert.equal(getReadableOnColor('#facc15'), '#0b1220');
  assert.equal(getReadableOnColor('#1d4ed8'), '#ffffff');
});
