import React from 'react';

export default function ThreatFusionLogo({ size = 30, className = '' }) {
  return (
    <svg width={size} height={size} viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg" className={className} role="img" aria-label="ThreatFusion AI">
      <defs>
        <linearGradient id="tf-shield-fill" x1="8" y1="5" x2="40" y2="44" gradientUnits="userSpaceOnUse"><stop stopColor="#102B4B"/><stop offset="1" stopColor="#071629"/></linearGradient>
        <linearGradient id="tf-shield-stroke" x1="8" y1="5" x2="40" y2="42" gradientUnits="userSpaceOnUse"><stop stopColor="#58B9FF"/><stop offset="1" stopColor="#20D4D2"/></linearGradient>
        <linearGradient id="tf-monogram" x1="15" y1="15" x2="33" y2="34" gradientUnits="userSpaceOnUse"><stop stopColor="#FFFFFF"/><stop offset="1" stopColor="#9FE8FF"/></linearGradient>
      </defs>
      <path d="M24 3.5 41 9.7v12.1c0 10.4-6.7 18.6-17 22.7C13.7 40.4 7 32.2 7 21.8V9.7L24 3.5Z" fill="url(#tf-shield-fill)" stroke="url(#tf-shield-stroke)" strokeWidth="2" strokeLinejoin="round"/>
      <path d="M24 7.2 37.5 12v9.7c0 8.4-5.2 15.2-13.5 18.8-8.3-3.6-13.5-10.4-13.5-18.8V12L24 7.2Z" stroke="#A9DFFF" strokeOpacity=".25"/>
      <path d="M15.5 16.2h17M24 16.2v17.1M24 23.4h8.4M24 30.2h6.3" stroke="url(#tf-monogram)" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round"/>
      <circle cx="24" cy="34.8" r="1.45" fill="#42D7D4"/>
    </svg>
  );
}
