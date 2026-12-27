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
    return () => {
      document.removeEventListener('mousedown', onMouseDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  const statusClass =
    health.status === 'healthy'
      ? 'status-healthy'
      : health.status === 'degraded'
      ? 'status-degraded'
      : 'status-unavailable';

  const statusText =
    health.status === 'healthy'
      ? 'Operational'
      : health.status === 'degraded'
      ? 'Degraded'
      : health.status === 'checking'
      ? 'Checking...'
      : 'Offline';

  const activeModulesReady = Object.values(health.modules || {}).filter((m) => m?.available).length;
  const activeItem = NAV_ITEMS.find((n) => n.id === activePage) || NAV_ITEMS[0];
  const activeGroup = NAV_GROUPS.find((g) => g.items.some((i) => i.id === activePage))?.title || 'Command Center';

  const notifications = useMemo(() => {
    const items = [];
    if (health.status !== 'healthy' && health.status !== 'checking') {
      items.push({
        id: 'sys-health',
        tone: 'danger',
        title: `Backend ${health.status === 'degraded' ? 'Degraded' : 'Unavailable'}`,
        detail: health.error || `${activeModulesReady}/3 detection modules loaded.`,
        target: 'health',
      });
    }
    if (authRequired && !authenticated) {
      items.push({
        id: 'auth-needed',
        tone: 'warn',
        title: 'API Session Unauthenticated',
        detail: 'Sign in with the backend API key to unlock protected endpoints.',
        action: 'auth',
      });
    }
    history
      .filter((h) => h.isThreat)
      .slice(0, 4)
      .forEach((h) => {
        items.push({
          id: h.id,
          tone: 'danger',
          title: `${String(h.module || '').toUpperCase()} Threat: ${h.prediction}`,
          detail: `${h.targetSummary || h.id} · Risk ${Number(h.riskScore || 0).toFixed(1)}/100`,
          target: 'history',
          time: new Date(h.timestamp).toLocaleTimeString(),
        });
      });
    return items;
  }, [health, activeModulesReady, authRequired, authenticated, history]);

  const handleSelectPage = (id) => {
    onNavigate(id);
    setOpenPopover(null);
    setMobileNavOpen(false);
  };

  return (
    <div className={`tf-app-shell ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}>
      {/* Layered Cybersecurity Backdrop */}
      <div className="tf-backdrop" aria-hidden="true">
        <div className="tf-backdrop-grid" />
        <div className="tf-backdrop-ambient" />
      </div>

      {/* Mobile Drawer Backdrop */}
      {mobileNavOpen && (
        <div
          className="tf-sidebar-scrim"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Collapsible Cyber Command Sidebar */}
      <aside
        className={`tf-sidebar ${mobileNavOpen ? 'mobile-open' : ''}`}
        aria-label="Primary Sidebar Navigation"
      >
        <div className="tf-sidebar-brand">
          <button
            type="button"
            className="tf-brand-btn"
            onClick={() => handleSelectPage('overview')}
            title="ThreatFusion AI Overview"
          >
            <ThreatFusionLogo size={28} />
            {!sidebarCollapsed && (
              <span className="tf-brand-meta">
                <span className="tf-brand-name">
                  THREATFUSION <span className="tf-brand-ai">AI</span>
                </span>
                <span className="tf-brand-sub">Threat Defense Platform</span>
              </span>
            )}
          </button>

          <button
            type="button"
            className="tf-collapse-btn"
            onClick={() => setSidebarCollapsed((c) => !c)}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {sidebarCollapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
          </button>

          <button
            type="button"
            className="tf-mobile-close"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation menu"
          >
            <X size={16} />
          </button>
        </div>

        <nav className="tf-sidebar-nav" aria-label="Primary Navigation">
          {NAV_GROUPS.map((group) => (
            <div key={group.title}>
              {!sidebarCollapsed && <div className="tf-nav-group-label">{group.title}</div>}
              <div className="tf-nav-group-items">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activePage === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={`tf-nav-btn ${isActive ? 'active' : ''}`}
                      onClick={() => handleSelectPage(item.id)}
                      title={sidebarCollapsed ? item.label : undefined}
                      aria-current={isActive ? 'page' : undefined}
                    >
                      <Icon size={16} strokeWidth={1.7} className="tf-nav-icon" />
                      {!sidebarCollapsed && <span className="tf-nav-label">{item.label}</span>}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="tf-sidebar-footer">
          <button
            type="button"
            className={`tf-sidebar-health ${statusClass}`}
            onClick={refreshHealth}
            title="Refresh ML & Backend health telemetry"
          >
            <span className="status-dot" />
            {!sidebarCollapsed && (
              <div>
                <div className="tf-sidebar-health-title">{statusText}</div>
                <div className="tf-sidebar-health-sub">{activeModulesReady}/3 ML Engines Ready</div>
              </div>
            )}
          </button>
        </div>
      </aside>

      {/* Main Workspace */}
      <div className="tf-workspace">
        <header className="tf-topbar">
          <div className="tf-topbar-left">
            <button
              type="button"
              className="tf-mobile-toggle"
              onClick={() => setMobileNavOpen((v) => !v)}
              aria-expanded={mobileNavOpen}
              aria-label="Open navigation menu"
            >
              <Menu size={17} />
            </button>

            <div className="tf-breadcrumb-wrap">
              <div className="tf-breadcrumb">
                <span className="tf-breadcrumb-group">{activeGroup}</span>
                <span>/</span>
                <span className="tf-breadcrumb-page">{activeItem.label}</span>
              </div>
              <div className="tf-topbar-desc">{activeItem.desc}</div>
            </div>
          </div>

          <div className="tf-controls" ref={controlsRef}>
            <button
              type="button"
              className={`tf-pill tf-hide-sm ${statusClass}`}
              onClick={refreshHealth}
              title={`Backend ${statusText} (${activeModulesReady}/3 modules) — click to refresh`}
            >
              <span className="status-dot" />
              <span>{statusText}</span>
              <span className="mono-text" style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                {activeModulesReady}/3
              </span>
              <RefreshCw size={11} />
            </button>

            {/* Notifications */}
            <div className="tf-popover-anchor">
              <button
                type="button"
                className={`tf-icon-btn ${openPopover === 'notifications' ? 'active' : ''}`}
                onClick={() => setOpenPopover((p) => (p === 'notifications' ? null : 'notifications'))}
                aria-expanded={openPopover === 'notifications'}
                aria-label={`Notifications (${notifications.length})`}
                title="Alerts & Notifications"
              >
                <Bell size={16} />
                {notifications.length > 0 && (
                  <span className="tf-badge-dot">{notifications.length > 9 ? '9+' : notifications.length}</span>
                )}
              </button>

              {openPopover === 'notifications' && (
                <div className="tf-popover-panel" role="dialog" aria-label="Notifications">
                  <div className="tf-popover-head">
                    <span>Security Notifications</span>
                    <span className="badge badge-info">{notifications.length} Active</span>
                  </div>
                  {notifications.length === 0 ? (
                    <div className="tf-popover-empty">
                      No active threat alerts or backend anomalies in this session.
                    </div>
                  ) : (
                    <div className="tf-popover-list">
                      {notifications.map((n) => (
                        <button
                          key={n.id}
                          type="button"
                          className="tf-notif-item"
                          onClick={() => {
                            if (n.action === 'auth') {
                              setOpenPopover(null);
                              openAuthModal();
                            } else if (n.target) {
                              handleSelectPage(n.target);
                            }
                          }}
                        >
                          <div className="tf-notif-top">
                            <span className={`badge ${n.tone === 'danger' ? 'badge-danger' : 'badge-warn'}`}>
                              {n.tone === 'danger' ? 'ALERT' : 'NOTICE'}
                            </span>
                            {n.time && <span className="tf-notif-time">{n.time}</span>}
                          </div>
                          <div className="tf-notif-title">{n.title}</div>
                          <div className="tf-notif-detail">{n.detail}</div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            <button
              type="button"
              className="tf-icon-btn"
              onClick={() => {
                setOpenPopover(null);
                setCustomizerOpen(true);
              }}
              title="Appearance & Theme Settings"
              aria-label="Open theme customizer"
            >
              <Settings size={16} />
            </button>

            <button
              type="button"
              className="tf-pill tf-theme-btn"
              onClick={toggleMode}
              title={`Switch to ${theme.mode === 'light' ? 'Dark' : 'Light'} Mode`}
              aria-label={`Switch to ${theme.mode === 'light' ? 'Dark' : 'Light'} Mode`}
            >
              {theme.mode === 'light' ? <Moon size={14} /> : <Sun size={14} />}
              <span className="tf-hide-sm">{theme.mode === 'light' ? 'Dark' : 'Light'}</span>
            </button>

            {/* Profile & Session Control */}
            <div className="tf-popover-anchor">
              <button
                type="button"
                id={authRequired && !authenticated ? 'dashboardAuthOpenBtn' : 'dashboardProfileBtn'}
                className={`tf-pill ${
                  authRequired ? (authenticated ? 'status-healthy' : 'status-degraded') : ''
                }`}
                onClick={() => setOpenPopover((p) => (p === 'profile' ? null : 'profile'))}
                aria-expanded={openPopover === 'profile'}
                aria-label="Operator profile and session controls"
              >
                {authRequired && authenticated ? (
                  <Lock size={13} />
                ) : authRequired ? (
                  <KeyRound size={13} />
                ) : (
                  <UserCheck size={14} />
                )}
                <span className="tf-hide-sm">
                  {authRequired ? (authenticated ? 'Session' : 'Sign In') : 'SOC Analyst'}
                </span>
                <ChevronDown size={12} className="tf-hide-sm" />
              </button>

              {openPopover === 'profile' && (
                <div className="tf-popover-panel tf-profile-panel" role="dialog" aria-label="Account and Session">
                  <div className="tf-popover-head">
                    <span>Operator Workspace</span>
                    <span className={`badge ${authRequired && !authenticated ? 'badge-warn' : 'badge-safe'}`}>
                      {authRequired ? (authenticated ? 'Authenticated' : 'Auth Required') : 'Local Mode'}
                    </span>
                  </div>
                  <div className="tf-profile-meta">
                    <div>
                      <span className="tf-meta-k">Session Method:</span>{' '}
                      <span className="mono-text">{method || (authRequired ? 'cookie' : 'local-open')}</span>
                    </div>
                    <div>
                      <span className="tf-meta-k">Active Modules:</span>{' '}
                      <span className="mono-text">{activeModulesReady} / 3 ML</span>
                    </div>
                  </div>
                  <div className="tf-profile-actions">
                    <button
                      type="button"
                      className="tf-dropdown-item"
                      onClick={() => {
                        setOpenPopover(null);
                        setCustomizerOpen(true);
                      }}
                    >
                      <span className="tf-dropdown-icon"><Palette size={15} /></span>
                      <span className="tf-dropdown-text">
                        <span className="tf-dropdown-title">Theme &amp; Surface Presets</span>
                        <span className="tf-dropdown-desc">Accents, contrast &amp; borders</span>
                      </span>
                    </button>
                    <button
                      type="button"
                      className="tf-dropdown-item"
                      onClick={() => handleSelectPage('health')}
                    >
                      <span className="tf-dropdown-icon"><Activity size={15} /></span>
                      <span className="tf-dropdown-text">
                        <span className="tf-dropdown-title">System Diagnostics</span>
                        <span className="tf-dropdown-desc">Inspect Flask &amp; ML readiness</span>
                      </span>
                    </button>
                    {authRequired && (
                      authenticated ? (
                        <button
                          id="dashboardAuthLogoutBtn"
                          type="button"
                          className="tf-dropdown-item"
                          onClick={() => {
                            setOpenPopover(null);
                            logout();
                          }}
                        >
                          <span className="tf-dropdown-icon"><LogOut size={15} /></span>
                          <span className="tf-dropdown-text">
                            <span className="tf-dropdown-title">Sign Out Session</span>
                            <span className="tf-dropdown-desc">Revoke HttpOnly auth cookie</span>
                          </span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="tf-dropdown-item"
                          onClick={() => {
                            setOpenPopover(null);
                            openAuthModal();
                          }}
                        >
                          <span className="tf-dropdown-icon"><KeyRound size={15} /></span>
                          <span className="tf-dropdown-text">
                            <span className="tf-dropdown-title">Authenticate API Key</span>
                            <span className="tf-dropdown-desc">Unlock protected SOC endpoints</span>
                          </span>
                        </button>
                      )
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="main-content">
          {authRequired && !authenticated && (
            <div id="dashboardAuthBanner" role="alert" className="auth-banner">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 13 }}>
                <KeyRound size={16} color="var(--status-warn)" />
                <span>
                  <strong>Authentication Required:</strong>{' '}
                  {authError || 'Sign in with the configured backend API key to access protected SOC endpoints, scans, and live streams.'}
                </span>
              </div>
              <button type="button" className="btn btn-primary btn-sm" onClick={openAuthModal}>
                Sign In with API Key
              </button>
            </div>
          )}

          {children}
        </main>
      </div>

      <ThemeCustomizerModal open={customizerOpen} onClose={() => setCustomizerOpen(false)} />
    </div>
  );
}
