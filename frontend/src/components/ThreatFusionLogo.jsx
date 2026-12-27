import React from 'react';

/**
 * ThreatFusion AI architectural shield-and-vortex mark.
 * Matte dark/ivory adaptive monochrome & electric/forest green brand emblem (DFX visual grammar).
 */
export default function ThreatFusionLogo({ size = 30, className = '' }) {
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
      {/* Clean geometric shield frame */}
      <path
        d="M20 3L34 8V18.8C34 27.9 28.05 34.7 20 37.5C11.95 34.7 6 27.9 6 18.8V8L20 3Z"
        fill="var(--bg-subtle, #11141a)"
        stroke="var(--accent-primary, #22ff66)"
        strokeWidth="1.6"
      />
      <path
        d="M20 5.6L31.4 9.7V18.7C31.4 26.2 26.45 31.95 20 34.45C13.55 31.95 8.6 26.2 8.6 18.7V9.7L20 5.6Z"
        stroke="var(--border-strong, rgba(255,255,255,0.22))"
        strokeWidth="0.8"
      />

      {/* Crisp tri-blade vortex in high-contrast ink + emerald focal core */}
      <path
        d="M20 10.2C24.5 10.2 28.1 13.5 28.6 17.9C26.75 15.35 24 14.15 21.05 14.65C19.65 14.9 18.65 15.85 18.35 17.15C17.65 14.25 18.1 11.7 20 10.2Z"
        fill="var(--text-primary, #f3f4f6)"
      />
      <path
        d="M27.6 23.3C25.35 27.2 20.6 28.85 16.5 27.1C19.6 26.75 22.1 25 23.1 22.2C23.6 20.85 23.25 19.45 22.35 18.5C25.15 19.35 27.1 21 27.6 23.3Z"
        fill="var(--text-primary, #f3f4f6)"
        fillOpacity="0.88"
      />
      <path
        d="M12.2 22.9C10.45 18.7 12 13.85 15.85 11.5C14.35 14.25 14.6 17.35 16.5 19.65C17.4 20.75 18.8 21.1 20.1 20.78C17.9 22.82 14.75 23.7 12.2 22.9Z"
        fill="var(--text-primary, #f3f4f6)"
        fillOpacity="0.78"
      />

      <circle cx="20" cy="19.3" r="2.2" fill="var(--accent-primary, #22ff66)" />
    </svg>
  );
}
