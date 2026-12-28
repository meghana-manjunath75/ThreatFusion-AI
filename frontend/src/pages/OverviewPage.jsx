import React from 'react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, ArrowRight, Globe, Mail, Network, ShieldCheck, Zap, Radio, ShieldAlert } from 'lucide-react';
import SmartScannerCard from '../components/SmartScannerCard';
import { useScanHistory } from '../context/ScanHistoryContext';

const tooltipStyle = { backgroundColor: 'var(--tooltip-bg)', color: 'var(--tooltip-text)', border: '1px solid var(--border-strong)', borderRadius: 8, fontSize: 12 };

function GlobeVisual() {
  return <div className="tf-globe-art" aria-hidden="true"><div className="tf-globe"><div className="tf-globe-latitudes"/><div className="tf-globe-longitudes"/><span className="tf-globe-node n1"/><span className="tf-globe-node n2"/><span className="tf-globe-node n3"/></div><span className="tf-orbit orbit-a"/><span className="tf-orbit orbit-b"/></div>;
}

export default function OverviewPage({ onNavigate }) {
  const { history = [], health = {} } = useScanHistory();
  const total = history.length;
  const threats = history.filter(x => x.isThreat).length;
  const ready = Object.values(health.modules || {}).filter(x => x?.available).length;
  const latest = history.slice(0, 5);
  const timeline = [...history].reverse().reduce((acc, item) => {
    const label = new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const row = acc.find(x => x.time === label);
    if (row) { row.scans += 1; row.threats += item.isThreat ? 1 : 0; }
    else acc.push({ time: label, scans: 1, threats: item.isThreat ? 1 : 0 });
    return acc;
  }, []);
  const engines = [
    { id: 'url', name: 'URL Phishing', model: health.modules?.url?.model_version || 'url_v2_lr', icon: Globe },
    { id: 'email', name: 'Email TF-IDF', model: health.modules?.email?.model_version || 'email_tfidf_lr_v1', icon: Mail },
    { id: 'network', name: 'Network XGBoost', model: health.modules?.network?.model_version || 'network_xgb_v1', icon: Network },
  ];
  const kpis = [
    { label: 'Detection Accuracy', value: '—', note: 'Metric not exposed by API', icon: ShieldCheck, tone: 'green' },
    { label: 'Average Scan Time', value: '—', note: 'Metric not exposed by API', icon: Zap, tone: 'green' },
    { label: 'Threats Detected', value: threats, note: `${total} session scans analysed`, icon: ShieldAlert, tone: 'green' },
    { label: 'Monitoring Active', value: health.status === 'healthy' ? 'Online' : 'Offline', note: `${ready}/3 detection engines ready`, icon: Radio, tone: 'green' },
  ];

  return <div className="tf-dashboard">
    <section className="tf-dashboard-hero">
      <div className="tf-hero-copy">
        <div className="tf-hero-kicker"><span/> SOC COMMAND CENTER</div>
        <h1>Advanced Threat Detection.<br/>Smarter <em>Cybersecurity.</em></h1>
        <p>Detect. Analyse. Prevent.</p>
        <div className="tf-hero-subline">Unified protection across URLs, email payloads and network traffic.</div>
      </div>
      <GlobeVisual/>
    </section>

    <section className="tf-kpi-grid" aria-label="Security metrics">
      {kpis.map(({label,value,note,icon:Icon,tone}) => <article className="tf-kpi" key={label}>
        <span className={`tf-kpi-icon ${tone}`}><Icon size={21}/></span>
        <div><strong>{value}</strong><span>{label}</span><small>{note}</small></div>
      </article>)}
    </section>

    <section className="tf-dashboard-main">
      <div className="tf-dashboard-panel tf-scanner-panel">
        <div className="tf-panel-heading"><div><span className="tf-panel-icon"><ShieldCheck size={19}/></span><div><h2>Universal Scanner</h2><p>Scan URLs, emails or network traffic</p></div></div><span className="tf-live-tag">READY</span></div>
        <SmartScannerCard/>
      </div>
      <div className="tf-dashboard-panel tf-trends-panel">
        <div className="tf-panel-heading"><div><span className="tf-panel-icon"><Activity size={19}/></span><div><h2>Threat Trends</h2><p>Recent session activity</p></div></div><span className="tf-period">THIS SESSION</span></div>
        {timeline.length ? <div className="tf-trend-chart"><ResponsiveContainer width="100%" height="100%"><AreaChart data={timeline}>
          <defs><linearGradient id="tfTrendFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--accent-primary)" stopOpacity={0.28}/><stop offset="95%" stopColor="var(--accent-primary)" stopOpacity={0.01}/></linearGradient></defs>
          <CartesianGrid stroke="var(--chart-grid)" vertical={false}/><XAxis dataKey="time" tick={{fill:'var(--chart-axis)',fontSize:10}} axisLine={false} tickLine={false}/><YAxis allowDecimals={false} width={25} tick={{fill:'var(--chart-axis)',fontSize:10}} axisLine={false} tickLine={false}/><Tooltip contentStyle={tooltipStyle}/><Area type="monotone" dataKey="scans" stroke="var(--accent-primary)" strokeWidth={2.5} fill="url(#tfTrendFill)" name="Scans" animationDuration={700}/></AreaChart></ResponsiveContainer></div> : <div className="tf-chart-empty"><Activity size={24}/><span>Your threat trend will appear after the first scan.</span></div>}
        <div className="tf-chart-foot"><span><i/> Scans</span><span>{total} total events</span></div>
      </div>
    </section>

    <section className="tf-dashboard-bottom">
      <div className="tf-dashboard-panel">
        <div className="tf-panel-heading"><div><span className="tf-panel-icon"><Radio size={19}/></span><div><h2>Recent Activity</h2><p>Latest security events</p></div></div><button className="tf-text-action" onClick={()=>onNavigate('history')}>View all <ArrowRight size={14}/></button></div>
        {latest.length ? <div className="tf-activity-list">{latest.map(item=><div className="tf-activity-row" key={item.id}><span className={`tf-activity-mark ${item.isThreat?'danger':''}`}/><div><strong>{String(item.module||'').toUpperCase()} scan</strong><small>{item.targetSummary||'Scanned input'} · {new Date(item.timestamp).toLocaleTimeString()}</small></div><span className={`tf-verdict ${item.isThreat?'danger':'safe'}`}>{item.prediction}</span></div>)}</div> : <div className="tf-empty-row">No scans yet. Your scan history will appear here.</div>}
      </div>
      <div className="tf-dashboard-panel">
        <div className="tf-panel-heading"><div><span className="tf-panel-icon"><Zap size={19}/></span><div><h2>Model Health</h2><p>Detection engine availability</p></div></div><span className={`tf-live-tag ${ready===3?'':'offline'}`}>{ready===3?'ALL SYSTEMS HEALTHY':'CHECK STATUS'}</span></div>
        <div className="tf-engine-list">{engines.map(({id,name,model,icon:Icon})=><div className="tf-engine-row" key={id}><span className="tf-engine-icon"><Icon size={17}/></span><div><strong>{name}</strong><small>{model}</small></div><span className={`tf-engine-status ${health.modules?.[id]?.available?'':'offline'}`}>{health.modules?.[id]?.available?'Online':'Offline'}</span></div>)}</div>
        <button className="tf-text-action tf-diagnostics-link" onClick={()=>onNavigate('health')}>System diagnostics <ArrowRight size={14}/></button>
      </div>
    </section>
  </div>;
}
