import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import {
  ACCENT_PRESETS,
  DARK_SURFACES,
  LIGHT_SURFACES,
  ensureReadableAccentInk,
  getContrastRatio,
  getReadableOnColor,
} from '../utils/themeContrast';

export {
  ACCENT_PRESETS,
  DARK_SURFACES,
  LIGHT_SURFACES,
  ensureReadableAccentInk,
  getContrastRatio,
  getReadableOnColor,
};

const THEME_STORAGE_KEY = 'threatfusion_theme_v1';

const DEFAULT_THEME = {
  mode: 'light',
  primaryAccent: '#1d4ed8',
  secondaryAccent: '#0284c7',
  lightSurface: 'cool-white',
  darkSurface: 'obsidian',
  contrast: 'standard',
  cardStyle: 'elevated',
  borderIntensity: 'subtle',
};

const ThemeContext = createContext(null);

export function ThemeProvider({ children }) {
  const [theme, setTheme] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(THEME_STORAGE_KEY) || '{}');
      return {
        ...DEFAULT_THEME,
        ...saved,
        mode: saved.mode === 'dark' ? 'dark' : 'light',
      };
    } catch {
      return DEFAULT_THEME;
    }
  });

  const activeSurface = theme.mode === 'dark' ? theme.darkSurface : theme.lightSurface;

  const contrastReport = useMemo(() => {
    const isDark = theme.mode === 'dark';
    const surfaceList = isDark ? DARK_SURFACES : LIGHT_SURFACES;
    const activeSurfaceObj = surfaceList.find((s) => s.id === activeSurface) || surfaceList[0];
    const buttonInk = getReadableOnColor(theme.primaryAccent);
    const accentInk = ensureReadableAccentInk(theme.primaryAccent, activeSurfaceObj.card, isDark);
    const buttonRatio = getContrastRatio(theme.primaryAccent, buttonInk);
    const surfaceRatio = getContrastRatio(accentInk, activeSurfaceObj.card);

    return {
      buttonInk,
      accentInk,
      buttonRatio: Number(buttonRatio.toFixed(2)),
      surfaceRatio: Number(surfaceRatio.toFixed(2)),
      surfaceCardHex: activeSurfaceObj.card,
      buttonPass: buttonRatio >= 4.5,
      surfacePass: surfaceRatio >= 4.5,
    };
  }, [theme.mode, theme.primaryAccent, activeSurface]);

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute('data-theme', theme.mode);
    root.setAttribute('data-surface', activeSurface);
    root.setAttribute('data-contrast', theme.contrast);
    root.setAttribute('data-card', theme.cardStyle);
    root.setAttribute('data-border', theme.borderIntensity);
    root.style.setProperty('--accent-primary', theme.primaryAccent);
    root.style.setProperty('--accent-secondary', theme.secondaryAccent);
    root.style.setProperty('--accent-contrast', contrastReport.buttonInk);
    root.style.setProperty('--accent-ink', contrastReport.accentInk);
    try {
      localStorage.setItem(
        THEME_STORAGE_KEY,
        JSON.stringify({ ...theme, surfacePreset: activeSurface })
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [theme, activeSurface, contrastReport.buttonInk, contrastReport.accentInk]);

  const toggleMode = () =>
    setTheme((prev) => ({ ...prev, mode: prev.mode === 'light' ? 'dark' : 'light' }));

  const updateTheme = (patch) => setTheme((prev) => ({ ...prev, ...patch }));
  const resetTheme = () => setTheme(DEFAULT_THEME);

  return (
    <ThemeContext.Provider
      value={{
        theme: { ...theme, surfacePreset: activeSurface },
        contrastReport,
        toggleMode,
        updateTheme,
        resetTheme,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used within ThemeProvider');
  return ctx;
}
