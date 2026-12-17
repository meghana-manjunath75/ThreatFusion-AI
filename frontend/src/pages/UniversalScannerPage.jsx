import React from 'react';
import { Sparkles } from 'lucide-react';
import SmartScannerCard from '../components/SmartScannerCard';

export default function UniversalScannerPage() {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <Sparkles size={20} className="accent-icon" />
            Universal Multi-Vector Scanner
          </h1>
          <p className="page-subheading">
            Automatic classification router dispatching URLs, Email payloads, and CIC-IDS2017 network flows to their dedicated ML engines.
          </p>
        </div>
        <span className="badge badge-info mono-text">POST /api/scan/auto</span>
      </div>

      <SmartScannerCard />
    </div>
  );
}
