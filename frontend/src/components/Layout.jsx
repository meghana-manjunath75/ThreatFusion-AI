import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  Bell,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Globe,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Mail,
  Menu,
  Moon,
  Network,
  Palette,
  Radio,
  RefreshCw,
  Settings,
  Share2,
  ShieldAlert,
  Sparkles,
  Sun,
  UserCheck,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useScanHistory } from '../context/ScanHistoryContext';
import { useTheme } from '../context/ThemeContext';
import ThemeCustomizerModal from './ThemeCustomizerModal';
import ThreatFusionLogo from './ThreatFusionLogo';

export const NAV_GROUPS = [
  {
    title: 'Command Center',
    items: [
      { id: 'overview', label: 'Overview', desc: 'Unified SOC telemetry & smart detection', icon: LayoutDashboard },
      { id: 'universal', label: 'Universal Scanner', desc: 'Auto-route URL, Email & Network payloads', icon: Sparkles },
    ],
  },
  {
    title: 'Detection Engines',
    items: [
      { id: 'url', label: 'URL Detection', desc: 'Offline lexical phishing analysis (37 features)', icon: Globe },
      { id: 'email', label: 'Email Detection', desc: 'TF-IDF & link inspection email analyzer', icon: Mail },
      { id: 'network', label: 'Network Detection', desc: 'CIC-IDS2017 XGBoost flow intrusion scanner', icon: Network },
    ],
  },
  {
    title: 'SOC & Intelligence',
    items: [
      { id: 'intel', label: 'Threat Intel', desc: 'Correlated incidents & analyst triage', icon: ShieldAlert },
      { id: 'graph', label: 'Threat Graph', desc: 'Interactive IOC relationship topology', icon: Share2 },
      { id: 'live', label: 'Live SOC', desc: 'Real-time Socket.IO telemetry stream', icon: Radio },
    ],
  },
  {
    title: 'Audit & System',
    items: [
      { id: 'history', label: 'Scan History', desc: 'Local scan audit ledger & CSV export', icon: History },
      { id: 'analytics', label: 'Analytics', desc: 'Detection distributions & timeline trends', icon: BarChart3 },
      { id: 'health', label: 'System Health', desc: 'Flask backend & ML model diagnostics', icon: Activity },
      { id: 'about', label: 'About', desc: 'ML pipeline architecture & score semantics', icon: Info },
    ],
  },
];

export const NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export default function Layout({ activePage, onNavigate, children }) {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [openPopover, setOpenPopover] = useState(null); // 'notifications' | 'profile' | null
  const [customizerOpen, setCustomizerOpen] = useState(false);
  const controlsRef = useRef(null);

  const { health, history, refreshHealth } = useScanHistory();
  const { authRequired, authenticated, method, error: authError, openAuthModal, logout } = useAuth();
  const { theme, toggleMode } = useTheme();

  useEffect(() => {
    const onMouseDown = (e) => {
      if (controlsRef.current && !controlsRef.current.contains(e.target)) {
        setOpenPopover(null);
      }
    };
    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        setOpenPopover(null);
        setMobileNavOpen(false);
      }
    };
    document.addEventListener('mousedown', onMouseDown);
    document.addEventListener('keydown', onKeyDown);
    return (
    <div className="tf-app-shell tf-reference-shell">
      <header className="tf-reference-header">
        <button type="button" className="tf-reference-brand" onClick={() => handleSelectPage('overview')} aria-label="ThreatFusion AI dashboard">
          <ThreatFusionLogo size={28}/>
          <span>ThreatFusion <b>AI</b></span>
        </button>
        <nav className="tf-reference-nav" aria-label="Main navigation">
          <button type="button" className={activePage==='overview'?'active':''} onClick={()=>handleSelectPage('overview')}><Activity size={14}/> Dashboard</button>
          <div className="tf-reference-menu">
            <button type="button" aria-expanded={openPopover==='detection'} onClick={()=>setOpenPopover(p=>p==='detection'?null:'detection')}>Detection <ChevronDown size={12}/></button>
            {openPopover==='detection'&&<div className="tf-reference-dropdown">{NAV_GROUPS[1].items.map(item=><button key={item.id} onClick={()=>handleSelectPage(item.id)}>{item.label}</button>)}<button onClick={()=>handleSelectPage('universal')}>Universal Scanner</button></div>}
          </div>
          <div className="tf-reference-menu">
            <button type="button" aria-expanded={openPopover==='intelligence'} onClick={()=>setOpenPopover(p=>p==='intelligence'?null:'intelligence')}>Intelligence <ChevronDown size={12}/></button>
            {openPopover==='intelligence'&&<div className="tf-reference-dropdown">{NAV_GROUPS[2].items.map(item=><button key={item.id} onClick={()=>handleSelectPage(item.id)}>{item.label}</button>)}</div>}
          </div>
          <button type="button" className={activePage==='analytics'?'active':''} onClick={()=>handleSelectPage('analytics')}> <BarChart3 size={14}/> Analytics</button>
          <div className="tf-reference-menu">
            <button type="button" aria-expanded={openPopover==='system'} onClick={()=>setOpenPopover(p=>p==='system'?null:'system')}>System <ChevronDown size={12}/></button>
            {openPopover==='system'&&<div className="tf-reference-dropdown">{NAV_GROUPS[3].items.map(item=><button key={item.id} onClick={()=>handleSelectPage(item.id)}>{item.label}</button>)}</div>}
          </div>
        </nav>
        <div className="tf-reference-actions" ref={controlsRef}>
          <button type="button" className="tf-reference-status" onClick={refreshHealth}><i className={statusClass}/> {health.status==='healthy'?'System Online':statusText}</button>
          <div className="tf-reference-menu">
            <button type="button" className="tf-reference-icon" aria-label="Notifications" onClick={()=>setOpenPopover(p=>p==='notifications'?null:'notifications')}><Bell size={16}/>{notifications.length>0&&<b>{notifications.length}</b>}</button>
            {openPopover==='notifications'&&<div className="tf-reference-dropdown tf-reference-notifications"><strong>Notifications</strong>{notifications.length?notifications.map(n=><button key={n.id} onClick={()=>n.action==='auth'?(setOpenPopover(null),openAuthModal()):handleSelectPage(n.target||'health')}><b>{n.title}</b><small>{n.detail}</small></button>):<p>No active notifications.</p>}</div>}
          </div>
          <button type="button" className="tf-reference-icon" onClick={toggleMode} aria-label="Toggle theme">{theme.mode==='dark'?<Sun size={16}/>:<Moon size={16}/>}</button>
          <div className="tf-reference-menu">
            <button type="button" className="tf-reference-profile" onClick={()=>setOpenPopover(p=>p==='profile'?null:'profile')}>M <ChevronDown size={12}/></button>
            {openPopover==='profile'&&<div className="tf-reference-dropdown tf-reference-profile-menu"><strong>{authRequired?(authenticated?'Authenticated session':'Sign in required'):'SOC Analyst'}</strong><button onClick={()=>{setOpenPopover(null);setCustomizerOpen(true)}}>Appearance settings</button><button onClick={()=>handleSelectPage('health')}>System diagnostics</button>{authRequired&&(authenticated?<button id="dashboardAuthLogoutBtn" onClick={()=>{setOpenPopover(null);logout()}}>Sign out</button>:<button id="dashboardAuthOpenBtn" onClick={()=>{setOpenPopover(null);openAuthModal()}}>Sign in with API key</button>)}</div>}
          </div>
        </div>
        <button type="button" className="tf-reference-mobile-menu" onClick={()=>setMobileNavOpen(v=>!v)} aria-label="Open navigation"><Menu size={18}/></button>
      </header>
      {mobileNavOpen&&<nav className="tf-reference-mobile-nav">{NAV_ITEMS.map(item=><button key={item.id} onClick={()=>handleSelectPage(item.id)}>{item.label}</button>)}</nav>}
      <main className="main-content tf-reference-content">
        {authRequired&&!authenticated&&<div id="dashboardAuthBanner" role="alert" className="auth-banner"><div style={{display:'flex',alignItems:'center',gap:10,fontSize:13}}><KeyRound size={16} color="var(--status-warn)"/><span><strong>Authentication Required:</strong> {authError||'Sign in with the configured backend API key to access protected SOC endpoints, scans, and live streams.'}</span></div><button type="button" className="btn btn-primary btn-sm" onClick={openAuthModal}>Sign In with API Key</button></div>}
        {children}
      </main>
      <ThemeCustomizerModal open={customizerOpen} onClose={()=>setCustomizerOpen(false)}/>
    </div>
  );

