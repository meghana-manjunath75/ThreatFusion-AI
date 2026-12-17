import React, { useId } from 'react';

/**
 * ThreatFusion AI Shield-and-Vortex emblem.
 * Designed for crisp vector scaling across light and dark commercial surfaces.
 */
export default function ThreatFusionLogo({ size = 34, className = '' }) {
  const uid = useId().replace(/:/g, '');
  const shieldGradId = `tf-shield-${uid}`;
  const vortexGradId = `tf-vortex-${uid}`;
  const coreGlowId = `tf-core-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={shieldGradId} x1="4" y1="3" x2="36" y2="38" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--accent-primary, #1d4ed8)" />
          <stop offset="55%" stopColor="var(--accent-secondary, #0284c7)" />
          <stop offset="100%" stopColor="#0f172a" />
        </linearGradient>
        <linearGradient id={vortexGradId} x1="11" y1="10" x2="29" y2="29" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.98" />
          <stop offset="65%" stopColor="#bae6fd" stopOpacity="0.95" />
          <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.88" />
        </linearGradient>
        <radialGradient id={coreGlowId} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="1" />
          <stop offset="100%" stopColor="#7dd3fc" stopOpacity="0.35" />
        </radialGradient>
      </defs>

      {/* Outer Faceted Shield */}
      <path
        d="M20 2.5L34.5 7.75V18.6C34.5 27.9 28.32 34.95 20 37.75C11.68 34.95 5.5 27.9 5.5 18.6V7.75L20 2.5Z"
        fill={`url(#${shieldGradId})`}
      />
      {/* Crisp Inner Chamfer Perimeter */}
      <path
        d="M20 4.6L32.4 9.1V18.5C32.4 26.6 27.05 32.8 20 35.4C12.95 32.8 7.6 26.6 7.6 18.5V9.1L20 4.6Z"
        stroke="rgba(255, 255, 255, 0.24)"
        strokeWidth="1"
      />

      {/* Tri-Arc Dynamic Vortex Blades converging at central fusion core */}
      <path
        d="M20 9.6C24.8 9.6 28.7 13.15 29.25 17.85C27.25 15.1 24.3 13.8 21.15 14.35C19.65 14.6 18.55 15.65 18.2 17.05C17.45 13.95 17.95 11.2 20 9.6Z"
        fill={`url(#${vortexGradId})`}
      />
      <path
        d="M28.15 23.6C25.75 27.75 20.65 29.55 16.25 27.65C19.6 27.3 22.25 25.4 23.35 22.4C23.88 20.95 23.52 19.45 22.52 18.42C25.55 19.32 27.62 21.1 28.15 23.6Z"
        fill={`url(#${vortexGradId})`}
        fillOpacity="0.92"
      />
      <path
        d="M11.65 23.15C9.75 18.65 11.4 13.45 15.55 10.95C13.92 13.92 14.2 17.22 16.25 19.68C17.22 20.85 18.7 21.25 20.12 20.9C17.75 23.08 14.35 24 11.65 23.15Z"
        fill={`url(#${vortexGradId})`}
        fillOpacity="0.86"
      />

      {/* Central Precision Fusion Core */}
      <circle cx="20" cy="19.3" r="3.1" fill={`url(#${coreGlowId})`} />
      <circle cx="20" cy="19.3" r="1.45" fill="#ffffff" />
    </svg>
  );
}
