import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowUpRight, Globe, Mail, Network, Radio, ShieldAlert } from 'lucide-react';
import SmartScannerCard from '../components/SmartScannerCard';
import { useScanHistory } from '../context/ScanHistoryContext';

const TOOLTIP_STYLE = {
  backgroundColor: 'var(--tooltip-bg)',
  color: 'var(--tooltip-text)',
  border: '1px solid var(--border-strong)',
  borderRadius: 3,
  boxShadow: 'var(--shadow-elevated)',
  fontSize: 12,
};

function DfxMatrixGraphic() {
  const rings = [24, 42, 60, 78, 96];
  return (
    <svg
      viewBox="0 0 240 200"
      aria-hidden="true"
      style={{
        width: '100%',
        maxWidth: 260,
        height: 150,
        margin: '4px auto 8px',
        display: 'block',
        color: 'var(--text-primary)',
      }}
    >
      <defs>
        <pattern id="dfxDotMatrix" width="12" height="12" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r="0.85" fill="currentColor" opacity="0.16" />
        </pattern>
      </defs>
      <rect width="240" height="200" fill="url(#dfxDotMatrix)" />
      {rings.map((r, i) => (
        <ellipse
          key={r}
          cx="120"
          cy="102"
          rx={r * 0.84}
          ry={r}
          fill="none"
          stroke="currentColor"
          strokeWidth="1.2"
          strokeDasharray={i % 2 === 0 ? '5 4' : '11 5 2 5'}
          opacity={0.14 + i * 0.08}
        />
      ))}
      <path
        d="M120 44 C100 44 86 60 86 82 L86 116 C86 138 100 156 120 156 C140 156 154 138 154 116"
        fill="none"
        stroke="var(--accent-text)"
        strokeWidth="1.6"
        strokeDasharray="4 3"
        opacity="0.8"
      />
      <path
        d="M120 62 C108 62 100 72 100 86 L100 112 C100 126 108 138 120 138 C132 138 140 126 140 112"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.4"
        opacity="0.55"
      />
      <line x1="28" y1="102" x2="212" y2="102" stroke="var(--accent-text)" strokeWidth="1" opacity="0.32" />
      <circle cx="120" cy="102" r="4" fill="var(--accent-primary)" />
    </svg>
  );
}

export default function OverviewPage({ onNavigate }) {
  const { history, health } = useScanHistory();

  const totalScans = history.length;
  const threatsDetected = history.filter((h) => h.isThreat).length;
  const safeInputs = totalScans - threatsDetected;
  const availableModules = Object.values(health.modules || {}).filter((m) => m?.available).length;
  const lastScanTs = history[0]?.timestamp ? new Date(history[0].timestamp).toLocaleTimeString() : 'Standby';

  const moduleBreakdown = ['url', 'email', 'network'].map((mod) => {
    const items = history.filter((h) => h.module === mod);
    const threatCount = items.filter((h) => h.isThreat).length;
    return {
      module: mod.toUpperCase(),
      Safe: items.length - threatCount,
      Threat: threatCount,
      total: items.length,
    };
  });

  const timelineBuckets = {};
  [...history].reverse().forEach((h) => {
    const key = new Date(h.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (!timelineBuckets[key]) timelineBuckets[key] = { time: key, total: 0, threats: 0 };
    timelineBuckets[key].total += 1;
    if (h.isThreat) timelineBuckets[key].threats += 1;
  });
  const timelineData = Object.values(timelineBuckets);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      {/* Editorial DFX Cybersecurity Hero + Attached 4-Column Telemetry Strip */}
      <section className="dfx-hero-shell" aria-label="ThreatFusion Command Overview">
        <div className="dfx-hero-main">
          <div>
            <div className="dfx-eyebrow">
              <span className="dfx-eyebrow-dot" />
              Enterprise Multi-Vector Threat Operations
            </div>
            <h1 className="dfx-hero-title">
              Unified Threat Detection Designed for Every Digital Vector
            </h1>
            <p className="dfx-hero-sub">
              Real-time ML classification across URLs, phishing email payloads, and CIC-IDS2017 network traffic—paired with explainable attribution, Chrome DNR enforcement, and SQLite threat correlation.
            </p>
            <div className="dfx-hero-actions">
              <button type="button" className="btn btn-primary" onClick={() => onNavigate('intel')}>
                <ShieldAlert size={14} /> Open Threat Intel
              </button>
              <button type="button" className="btn btn-ghost" onClick={() => onNavigate('live')}>
                <Radio size={14} color="var(--accent-text)" /> Live SOC Stream
              </button>
            </div>
          </div>

          <div className="dfx-visual-panel">
            <div className="dfx-visual-meta">
              <span>ENGINE MATRIX</span>
              <span style={{ color: health.status === 'healthy' ? 'var(--status-safe)' : 'var(--status-warn)' }}>
                {health.status === 'healthy' ? '● ONLINE' : `● ${String(health.status || 'UNKNOWN').toUpperCase()}`}
              </span>
            </div>

            <DfxMatrixGraphic />

            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {[
                { key: 'url', label: 'URL Phishing', fallback: 'url_v2_lr' },
                { key: 'email', label: 'Email TF-IDF', fallback: 'email_tfidf_lr_v1' },
                { key: 'network', label: 'Network XGBoost', fallback: 'network_xgb_v1' },
              ].map((m) => {
                const info = health.modules?.[m.key];
                const ok = Boolean(info?.available);
                return (
                  <div
                    key={m.key}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '6px 9px',
                      borderRadius: 2,
                      background: 'var(--bg-card-solid)',
                      border: '1px solid var(--border-color)',
                      fontSize: 12,
                    }}
                  >
                    <div>
                      <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{m.label}</span>
                      <span className="mono-text" style={{ marginLeft: 8, fontSize: 10.5, color: 'var(--text-muted)' }}>
                        {info?.model_version || m.fallback}
                      </span>
                    </div>
                    <span className={`badge ${ok ? 'badge-safe' : 'badge-danger'}`}>
                      {ok ? 'READY' : 'OFFLINE'}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Attached 4-Column Architectural Stat Strip */}
        <div className="dfx-strip-4">
          <div className="dfx-strip-cell">
            <div className="dfx-strip-num">{totalScans}</div>
            <div className="dfx-strip-label">Session Scans</div>
            <div className="dfx-strip-meta">Last scan: {lastScanTs}</div>
          </div>
          <div className="dfx-strip-cell">
            <div className="dfx-strip-num" style={{ color: threatsDetected > 0 ? 'var(--status-danger)' : 'var(--text-primary)' }}>
              {threatsDetected}
            </div>
            <div className="dfx-strip-label">Threats Detected</div>
            <div className="dfx-strip-meta">PHISHING, MALICIOUS, or ATTACK</div>
          </div>
          <div className="dfx-strip-cell">
            <div className="dfx-strip-num" style={{ color: 'var(--accent-text)' }}>
              {safeInputs}
            </div>
            <div className="dfx-strip-label">Safe Inputs</div>
            <div className="dfx-strip-meta">BENIGN or LEGITIMATE</div>
          </div>
          <div className="dfx-strip-cell">
            <div className="dfx-strip-num">{availableModules}/3</div>
            <div className="dfx-strip-label">Active Engines</div>
            <div className="dfx-strip-meta">Verified via /api/health</div>
          </div>
        </div>
      </section>

      {/* Flush 3-Column Detection Modules Bento (DFX Bottom-Green Bar Pattern) */}
      <section aria-label="Detection Modules">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 10,
          }}
        >
          <span
            style={{
              fontFamily: 'var(--font-display)',
              fontSize: 12,
              fontWeight: 700,
              textTransform: 'uppercase',
              letterSpacing: '0.1em',
              color: 'var(--text-muted)',
            }}
          >
            Detection Coverage
          </span>
          <span className="mono-text" style={{ color: 'var(--text-muted)' }}>
            3 SPECIALIZED MODELS
          </span>
        </div>

        <div className="dfx-bento-3">
          {[
            {
              id: 'url',
              title: 'URL Detection',
              desc: 'Offline 37-feature lexical phishing classifier paired with SQLite threat intelligence & government registry checks.',
              icon: Globe,
              badge: 'url_v2_lr',
            },
            {
              id: 'email',
              title: 'Email Detection',
              desc: 'TF-IDF + Logistic Regression analyzer inspecting sender urgency, headers, phishing phrasing, and embedded URLs.',
              icon: Mail,
              badge: 'TF-IDF + LR',
            },
            {
              id: 'network',
              title: 'Network Detection',
              desc: 'CIC-IDS2017 XGBoost classifier detecting DDoS, PortScan, Brute Force, and anomalous flow telemetry.',
              icon: Network,
              badge: 'XGBoost',
            },
          ].map((mod) => {
            const Icon = mod.icon;
            return (
              <button
                key={mod.id}
                type="button"
                className="dfx-bento-cell"
                onClick={() => onNavigate(mod.id)}
              >
                <div>
                  <div className="dfx-bento-head">
                    <span className="dfx-bento-title">
                      <Icon size={15} strokeWidth={1.7} color="var(--accent-text)" />
                      {mod.title}
                    </span>
                    <span className="badge badge-muted mono-text">{mod.badge}</span>
                  </div>
                  <p className="dfx-bento-desc">{mod.desc}</p>
                </div>
                <div className="dfx-bento-foot">
                  <span>Open Workspace</span>
                  <ArrowUpRight size={14} />
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Universal Auto-Detect Scanner */}
      <SmartScannerCard />

      {/* Core Threat Visualizations (Real Session History Only) */}
      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Classification by Module</span>
            <span className="badge badge-muted">SESSION DATA</span>
          </div>
          {totalScans === 0 ? (
            <div className="chart-empty-state">
              No scans recorded in this session yet. Execute a URL, Email, or Network scan above to view verified model breakdowns.
            </div>
          ) : (
            <div style={{ width: '100%', height: 230 }}>
              <ResponsiveContainer>
                <BarChart data={moduleBreakdown}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                  <XAxis dataKey="module" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 11.5 }} />
                  <YAxis stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 11.5 }} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12 }} />
                  <Bar dataKey="Safe" fill="var(--status-safe)" radius={[2, 2, 0, 0]} animationBegin={0} animationDuration={320} />
                  <Bar dataKey="Threat" fill="var(--status-danger)" radius={[2, 2, 0, 0]} animationBegin={0} animationDuration={320} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <span>Scan Activity Timeline</span>
            <span className="badge badge-muted">LIVE STREAM</span>
          </div>
          {timelineData.length === 0 ? (
            <div className="chart-empty-state">
              Session timeline will populate automatically once scans run.
            </div>
          ) : (
            <div style={{ width: '100%', height: 230 }}>
              <ResponsiveContainer>
                <AreaChart data={timelineData}>
                  <defs>
                    <linearGradient id="overviewTotalGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--accent-primary)" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="var(--accent-primary)" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="overviewThreatGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--status-danger)" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="var(--status-danger)" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                  <XAxis dataKey="time" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 11.5 }} />
                  <YAxis stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 11.5 }} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12 }} />
                  <Area type="monotone" dataKey="total" stroke="var(--accent-primary)" strokeWidth={1.8} fill="url(#overviewTotalGrad)" name="Total Scans" animationBegin={0} animationDuration={320} />
                  <Area type="monotone" dataKey="threats" stroke="var(--status-danger)" strokeWidth={1.8} fill="url(#overviewThreatGrad)" name="Threats" animationBegin={0} animationDuration={320} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Recent Scan Ledger */}
      <div className="card">
        <div className="card-title">
          <span>Recent Scan Activity</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate('health')}>
              Engine Diagnostics
            </button>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate('history')}>
              View Full Ledger
            </button>
          </div>
        </div>
        {history.length === 0 ? (
          <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
            No scans recorded yet in this browser session.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scan ID</th>
                  <th>Module</th>
                  <th>Target</th>
                  <th>Prediction</th>
                  <th>Risk Score</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 6).map((item) => (
                  <tr key={item.id}>
                    <td className="mono-text">{item.id}</td>
                    <td style={{ textTransform: 'uppercase', fontWeight: 600 }}>{item.module}</td>
                    <td className="mono-text" style={{ maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--text-secondary)' }}>
                      {item.targetSummary || '--'}
                    </td>
                    <td>
                      <span className={`badge ${item.isThreat ? 'badge-danger' : 'badge-safe'}`}>
                        {item.prediction}
                      </span>
                    </td>
                    <td className="tabular-nums">{Number(item.riskScore || 0).toFixed(2)}</td>
                    <td style={{ color: 'var(--text-secondary)' }}>
                      {new Date(item.timestamp).toLocaleTimeString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
