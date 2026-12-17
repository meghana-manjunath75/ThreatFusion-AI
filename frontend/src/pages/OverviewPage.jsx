import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Clock,
  Globe,
  Mail,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import SmartScannerCard from '../components/SmartScannerCard';
import { useScanHistory } from '../context/ScanHistoryContext';

const TOOLTIP_STYLE = {
  backgroundColor: 'var(--tooltip-bg)',
  color: 'var(--tooltip-text)',
  border: '1px solid var(--border-strong)',
  borderRadius: 10,
  boxShadow: 'var(--shadow-elevated)',
  fontSize: 12.5,
};

export default function OverviewPage({ onNavigate }) {
  const { history, health } = useScanHistory();

  const totalScans = history.length;
  const threatsDetected = history.filter((h) => h.isThreat).length;
  const safeInputs = totalScans - threatsDetected;
  const availableModules = Object.values(health.modules || {}).filter((m) => m?.available).length;
  const lastScanTs = history[0]?.timestamp ? new Date(history[0].timestamp).toLocaleTimeString() : 'None yet';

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

  const pieData = (mod) => {
    const row = moduleBreakdown.find((r) => r.module === mod);
    if (!row || row.total === 0) return [];
    return [
      { name: 'Safe', value: row.Safe, color: 'var(--status-safe)' },
      { name: 'Threat', value: row.Threat, color: 'var(--status-danger)' },
    ];
  };

  const timelineBuckets = {};
  [...history].reverse().forEach((h) => {
    const key = new Date(h.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (!timelineBuckets[key]) timelineBuckets[key] = { time: key, total: 0, threats: 0 };
    timelineBuckets[key].total += 1;
    if (h.isThreat) timelineBuckets[key].threats += 1;
  });
  const timelineData = Object.values(timelineBuckets);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Clean Overview Heading Row (restored layout, no decorative photo banner) */}
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">Security Operations Overview</h1>
          <p className="page-subheading">
            Unified URL, Email, and CIC-IDS2017 ML threat classification with live SOC telemetry.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate('intel')}>
            <ShieldAlert size={14} /> Threat Intelligence
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => onNavigate('live')}>
            Live SOC Stream <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {/* 1. Smart Auto-Detect Scanner (Original Top Position) */}
      <SmartScannerCard />

      {/* 2. KPI Summary Cards */}
      <div className="grid-4">
        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Total Scans</span>
            <span className="kpi-icon-box">
              <Activity size={16} color="var(--accent-primary)" />
            </span>
          </div>
          <div className="kpi-value">{totalScans}</div>
          <div className="kpi-foot">
            <Clock size={12} /> Last scan: {lastScanTs}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Threats Detected</span>
            <span className="kpi-icon-box">
              <ShieldAlert size={16} color="var(--status-danger)" />
            </span>
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-danger)' }}>{threatsDetected}</div>
          <div className="kpi-foot">PHISHING, MALICIOUS, or ATTACK</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Safe Inputs</span>
            <span className="kpi-icon-box">
              <ShieldCheck size={16} color="var(--status-safe)" />
            </span>
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-safe)' }}>{safeInputs}</div>
          <div className="kpi-foot">BENIGN or LEGITIMATE</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Active Detection Modules</span>
            <span className="kpi-icon-box">
              <CheckCircle2 size={16} color="var(--accent-secondary)" />
            </span>
          </div>
          <div className="kpi-value">{availableModules} / 3</div>
          <div className="kpi-foot">Verified live via /api/health</div>
        </div>
      </div>

      {/* 3. Quick-Access Scanning Cards */}
      <div className="grid-3">
        {[
          {
            id: 'url',
            title: 'URL Detection',
            desc: 'Offline lexical analysis for phishing URLs (url_v2_lr).',
            icon: Globe,
            color: 'var(--accent-primary)',
            badge: '37 Features',
          },
          {
            id: 'email',
            title: 'Email Detection',
            desc: 'TF-IDF + Logistic Regression phishing email scanner.',
            icon: Mail,
            color: 'var(--accent-secondary)',
            badge: 'TF-IDF + LR',
          },
          {
            id: 'network',
            title: 'Network Detection',
            desc: 'CIC-IDS2017 JSON flow & CSV intrusion analyzer.',
            icon: Network,
            color: 'var(--status-safe)',
            badge: 'XGBoost',
          },
        ].map((q) => {
          const Icon = q.icon;
          return (
            <div
              key={q.id}
              className="card card-interactive"
              style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 14 }}
            >
              <div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontWeight: 700, fontSize: 14.5, color: 'var(--text-primary)' }}>
                    <span className="kpi-icon-box">
                      <Icon size={17} color={q.color} />
                    </span>
                    <span>{q.title}</span>
                  </div>
                  <span className="badge badge-info mono-text">{q.badge}</span>
                </div>
                <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 10, lineHeight: 1.55 }}>
                  {q.desc}
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                style={{ alignSelf: 'flex-start' }}
                onClick={() => onNavigate(q.id)}
              >
                Open Scanner <ArrowRight size={13} />
              </button>
            </div>
          );
        })}
      </div>

      {/* 4. Core Charts */}
      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Benign vs. Malicious by Module</span>
            <span className="badge badge-info">Actual History</span>
          </div>
          {totalScans === 0 ? (
            <div className="chart-empty-state">
              No scans recorded yet. Run a URL, Email, or Network scan to populate live charts.
            </div>
          ) : (
            <div style={{ width: '100%', height: 245 }}>
              <ResponsiveContainer>
                <BarChart data={moduleBreakdown}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                  <XAxis dataKey="module" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} />
                  <YAxis stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12 }} />
                  <Bar dataKey="Safe" fill="var(--status-safe)" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="Threat" fill="var(--status-danger)" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <span>Scan Activity Over Time</span>
            <span className="badge badge-violet">Session Timeline</span>
          </div>
          {timelineData.length === 0 ? (
            <div className="chart-empty-state">
              Timeline will populate as scans are executed.
            </div>
          ) : (
            <div style={{ width: '100%', height: 245 }}>
              <ResponsiveContainer>
                <AreaChart data={timelineData}>
                  <defs>
                    <linearGradient id="overviewTotalGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--accent-primary)" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="var(--accent-primary)" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="overviewThreatGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--status-danger)" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="var(--status-danger)" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                  <XAxis dataKey="time" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} />
                  <YAxis stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12 }} />
                  <Area type="monotone" dataKey="total" stroke="var(--accent-primary)" strokeWidth={2} fill="url(#overviewTotalGrad)" name="Total Scans" />
                  <Area type="monotone" dataKey="threats" stroke="var(--status-danger)" strokeWidth={2} fill="url(#overviewThreatGrad)" name="Threats" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* 5. Per-module Pie Distributions */}
      <div className="grid-3">
        {['URL', 'EMAIL', 'NETWORK'].map((mod) => {
          const data = pieData(mod);
          return (
            <div key={mod} className="card">
              <div className="card-title">
                <span>{mod} Threat Distribution</span>
              </div>
              {data.length === 0 ? (
                <div className="chart-empty-state" style={{ padding: '28px 12px' }}>
                  No {mod.toLowerCase()} scans recorded yet.
                </div>
              ) : (
                <div style={{ width: '100%', height: 175 }}>
                  <ResponsiveContainer>
                    <PieChart>
                      <Pie data={data} dataKey="value" nameKey="name" innerRadius={44} outerRadius={66} paddingAngle={3}>
                        {data.map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                      <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12 }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* 6. Recent Activity + Model Availability */}
      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Recent Scan Activity</span>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate('history')}>
              View All
            </button>
          </div>
          {history.length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>No recent scans recorded.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Scan ID</th>
                    <th>Module</th>
                    <th>Prediction</th>
                    <th>Risk</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {history.slice(0, 5).map((item) => (
                    <tr key={item.id}>
                      <td className="mono-text">{item.id}</td>
                      <td style={{ textTransform: 'uppercase', fontWeight: 600 }}>{item.module}</td>
                      <td>
                        <span className={`badge ${item.isThreat ? 'badge-danger' : 'badge-safe'}`}>
                          {item.prediction}
                        </span>
                      </td>
                      <td className="tabular-nums">{item.riskScore.toFixed(2)}</td>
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

        <div className="card">
          <div className="card-title">
            <span>Individual ML Model Health</span>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate('health')}>
              Details
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {['url', 'email', 'network'].map((mod) => {
              const info = health.modules?.[mod];
              const ok = Boolean(info?.available);
              return (
                <div key={mod} className="health-item-row">
                  <div>
                    <div className="health-item-title">{mod} Detection</div>
                    <div className="mono-text health-item-ver">
                      {info?.model_version || 'Unavailable'}
                    </div>
                  </div>
                  <span className={`badge ${ok ? 'badge-safe' : 'badge-danger'}`}>
                    {ok ? 'Healthy' : 'Unavailable'}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
