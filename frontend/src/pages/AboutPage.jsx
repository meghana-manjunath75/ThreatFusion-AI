import React from 'react';
import { Info, Shield } from 'lucide-react';

export default function AboutPage() {
  return (
    <div style={{ maxWidth: 880, display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            <Shield size={18} color="var(--accent-primary)" />
            About ThreatFusion AI
          </span>
          <span className="badge badge-info">Multi-Vector Detection Platform</span>
        </div>
        <p style={{ fontSize: 13.5, color: 'var(--text-secondary)', lineHeight: 1.65 }}>
          ThreatFusion AI is an integrated multi-vector cybersecurity threat detection system combining three independently trained and validated Machine Learning pipelines behind a unified Flask API (`app.py`):
        </p>

        <div className="grid-3" style={{ marginTop: 18 }}>
          <div style={{ padding: 14, borderRadius: 10, background: 'var(--bg-subtle)', border: '1px solid var(--border-color)' }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 6 }}>URL Detection</div>
            <div className="mono-text" style={{ color: 'var(--accent-primary)', marginBottom: 6 }}>url_v2_lr</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              37 offline lexical features with Regularized Logistic Regression trained on Mendeley + PhiUSIIL (683,074 unique URLs).
            </div>
          </div>

          <div style={{ padding: 14, borderRadius: 10, background: 'var(--bg-subtle)', border: '1px solid var(--border-color)' }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 6 }}>Email Detection</div>
            <div className="mono-text" style={{ color: 'var(--accent-secondary)', marginBottom: 6 }}>email_tfidf_lr_v1</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              TF-IDF unigrams + balanced Logistic Regression trained on Nazario phishing + Enron legitimate ham (17,024 emails).
            </div>
          </div>

          <div style={{ padding: 14, borderRadius: 10, background: 'var(--bg-subtle)', border: '1px solid var(--border-color)' }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 6 }}>Network Intrusion</div>
            <div className="mono-text" style={{ color: 'var(--status-safe)', marginBottom: 6 }}>network_xgb_v1</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              32 selected CIC-IDS2017 flow features with Binary &amp; 9-class Multiclass XGBoost (2.498M cleaned records).
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Info size={16} color="var(--accent-secondary)" />
            Score Semantics &amp; Scope Notice
          </span>
        </div>
        <ul style={{ paddingLeft: 18, color: 'var(--text-secondary)', fontSize: 13, lineHeight: 1.7 }}>
          <li><strong>Risk Score (0–100):</strong> Percentage-scaled uncalibrated classifier risk indicator.</li>
          <li><strong>Model Score (0–1):</strong> Raw uncalibrated classifier confidence, not a calibrated real-world probability of compromise.</li>
          <li><strong>Offline Scope:</strong> URL scanning never visits, crawls, or queries DNS/WHOIS for submitted URLs.</li>
        </ul>
      </div>
    </div>
  );
}
