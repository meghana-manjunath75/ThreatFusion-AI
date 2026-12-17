import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  Bell,
  ChevronDown,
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

export const TOP_NAV_STRUCTURE = [
  {
    type: 'link',
    id: 'overview',
    label: 'Overview',
    desc: 'Unified SOC telemetry & quick scan',
    icon: LayoutDashboard,
  },
  {
    type: 'dropdown',
    id: 'detection',
    label: 'Detection Modules',
    items: [
      { id: 'url', label: 'URL Detection', desc: 'Offline lexical phishing analysis (37 features)', icon: Globe },
      { id: 'email', label: 'Email Detection', desc: 'TF-IDF & link inspection email analyzer', icon: Mail },
      { id: 'network', label: 'Network Detection', desc: 'CIC-IDS2017 XGBoost flow intrusion scanner', icon: Network },
      { id: 'universal', label: 'Universal Scanner', desc: 'Auto-route URL, Email & Network payloads', icon: Sparkles },
    ],
  },
  {
    type: 'dropdown',
    id: 'soc',
    label: 'SOC & Intelligence',
    items: [
      { id: 'intel', label: 'Threat Intelligence', desc: 'Correlated incidents & analyst triage', icon: ShieldAlert },
      { id: 'graph', label: 'Threat Graph', desc: 'Interactive IOC relationship topology', icon: Share2 },
      { id: 'live', label: 'Live SOC', desc: 'Real-time Socket.IO event telemetry stream', icon: Radio },
    ],
  },
  {
    type: 'dropdown',
    id: 'audit',
    label: 'Audit & System',
    items: [
      { id: 'history', label: 'Scan History', desc: 'Local scan audit ledger & CSV export', icon: History },
      { id: 'analytics', label: 'Analytics', desc: 'Detection distributions & timeline trends', icon: BarChart3 },
      { id: 'health', label: 'System Health', desc: 'Flask backend & ML model diagnostics', icon: Activity },
    ],
  },
  {
    type: 'link',
    id: 'about',
    label: 'About',
    desc: 'ML pipeline architecture & score semantics',
    icon: Info,
  },
];

export const NAV_ITEMS = TOP_NAV_STRUCTURE.flatMap((entry) =>
  entry.type === 'link' ? [entry] : entry.items
);

function getSceneVariant(activePage) {
  if (['url', 'email', 'network', 'universal'].includes(activePage)) return 'scanner';
  if (['intel', 'graph', 'live'].includes(activePage)) return 'soc';
  if (['history', 'analytics', 'health', 'about'].includes(activePage)) return 'audit';
  return 'overview';
}

export default function Layout({ activePage, onNavigate, children }) {
  const [openMenu, setOpenMenu] = useState(null); // 'detection' | 'soc' | 'audit' | 'notifications' | 'profile' | null
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [customizerOpen, setCustomizerOpen] = useState(false);
  const headerRef = useRef(null);

  const { health, history, refreshHealth } = useScanHistory();
  const { authRequired, authenticated, method, error: authError, openAuthModal, logout } = useAuth();
  const { theme, toggleMode } = useTheme();

  useEffect(() => {
    const handleOutside = (e) => {
      if (headerRef.current && !headerRef.current.contains(e.target)) {
        setOpenMenu(null);
      }
    };
    const handleEsc = (e) => {
      if (e.key === 'Escape') {
        setOpenMenu(null);
        setMobileNavOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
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
  const sceneVariant = getSceneVariant(activePage);

  // Real notification items strictly derived from live session scan threats, backend health, and auth state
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
    setOpenMenu(null);
    setMobileNavOpen(false);
  };

  const toggleDropdown = (id) => {
    setOpenMenu((prev) => (prev === id ? null : id));
  };

  return (
    <div className={`tf-shell tf-scene-${sceneVariant}`}>
      {/* Layered Cybersecurity Backdrop Canvas (CSS + subtle SVG coordinate grid) */}
      <div className="tf-backdrop" aria-hidden="true">
        <div className="tf-backdrop-grid" />
        <div className="tf-backdrop-ambient" />
      </div>

      {/* Horizontal Commercial Header Navigation */}
      <header className="tf-header" ref={headerRef}>
        <div className="tf-header-inner">
          {/* Left: Brand Identity */}
          <div className="tf-brand-zone">
            <button
              type="button"
              className="tf-brand-btn"
              onClick={() => handleSelectPage('overview')}
              title="Return to ThreatFusion AI Overview"
            >
              <span className="tf-logo-wrap">
                <ThreatFusionLogo size={34} />
              </span>
              <span className="tf-brand-meta">
                <span className="tf-brand-name">
                  ThreatFusion <span className="tf-brand-ai">AI</span>
                </span>
                <span className="tf-brand-sub">Threat Intelligence Platform</span>
              </span>
            </button>
          </div>

          {/* Center: Desktop Primary Horizontal Navigation */}
          <nav className="tf-nav" aria-label="Primary Navigation">
            {TOP_NAV_STRUCTURE.map((entry) => {
              if (entry.type === 'link') {
                const Icon = entry.icon;
                const isActive = activePage === entry.id;
                return (
                  <button
                    key={entry.id}
                    type="button"
                    className={`tf-nav-item ${isActive ? 'active' : ''}`}
                    onClick={() => handleSelectPage(entry.id)}
                    aria-current={isActive ? 'page' : undefined}
                  >
                    <Icon size={15} strokeWidth={2} />
                    <span>{entry.label}</span>
                  </button>
                );
              }

              const hasActiveChild = entry.items.some((item) => item.id === activePage);
              const isOpen = openMenu === entry.id;

              return (
                <div key={entry.id} className="tf-dropdown-wrap">
                  <button
                    type="button"
                    className={`tf-nav-item ${hasActiveChild ? 'active' : ''} ${isOpen ? 'open' : ''}`}
                    onClick={() => toggleDropdown(entry.id)}
                    aria-expanded={isOpen}
                    aria-haspopup="menu"
                  >
                    <span>{entry.label}</span>
                    <ChevronDown
                      size={14}
                      className={`tf-chevron ${isOpen ? 'rotated' : ''}`}
                    />
                  </button>

                  {isOpen && (
                    <div className="tf-dropdown-menu" role="menu" aria-label={entry.label}>
                      {entry.items.map((item) => {
                        const ItemIcon = item.icon;
                        const itemActive = activePage === item.id;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            role="menuitem"
                            className={`tf-dropdown-item ${itemActive ? 'active' : ''}`}
                            onClick={() => handleSelectPage(item.id)}
                          >
                            <span className="tf-dropdown-icon">
                              <ItemIcon size={16} />
                            </span>
                            <span className="tf-dropdown-text">
                              <span className="tf-dropdown-title">{item.label}</span>
                              <span className="tf-dropdown-desc">{item.desc}</span>
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </nav>

          {/* Right: Telemetry, Notifications, Profile, Settings & Theme Controls */}
          <div className="tf-controls">
            {/* Live Health Status Pill */}
            <button
              type="button"
              className={`tf-pill tf-health-pill tf-hide-xs ${statusClass}`}
              onClick={refreshHealth}
              title={`Backend ${statusText} (${activeModulesReady}/3 ML modules) — click to refresh`}
              aria-label={`Backend status: ${statusText}`}
            >
              <span className="status-dot" />
              <span className="tf-hide-md">{statusText}</span>
              <span className="tf-health-ratio mono-text tf-hide-lg">{activeModulesReady}/3</span>
              <RefreshCw size={11} />
            </button>

            {/* Notifications Menu */}
            <div className="tf-popover-anchor">
              <button
                type="button"
                className={`tf-icon-btn ${openMenu === 'notifications' ? 'active' : ''}`}
                onClick={() => toggleDropdown('notifications')}
                aria-expanded={openMenu === 'notifications'}
                aria-label={`Notifications (${notifications.length})`}
                title="Alerts & Notifications"
              >
                <Bell size={16} />
                {notifications.length > 0 && (
                  <span className="tf-badge-dot">{notifications.length > 9 ? '9+' : notifications.length}</span>
                )}
              </button>

              {openMenu === 'notifications' && (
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
                              setOpenMenu(null);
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

            {/* Settings / Theme Customizer */}
            <button
              type="button"
              className="tf-icon-btn tf-hide-xs"
              onClick={() => {
                setOpenMenu(null);
                setCustomizerOpen(true);
              }}
              title="Appearance & Surface Settings"
              aria-label="Open theme customizer"
            >
              <Settings size={16} />
            </button>

            {/* Dark / Light Theme Switcher */}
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
                  authRequired
                    ? authenticated
                      ? 'status-healthy'
                      : 'status-degraded'
                    : ''
                }`}
                onClick={() => toggleDropdown('profile')}
                aria-expanded={openMenu === 'profile'}
                aria-label="Operator profile and session controls"
              >
                {authRequired && authenticated ? (
                  <Lock size={13} />
                ) : authRequired ? (
                  <KeyRound size={13} />
                ) : (
                  <UserCheck size={14} />
                )}
                <span className="tf-hide-md">
                  {authRequired ? (authenticated ? 'Session' : 'Sign In') : 'SOC Analyst'}
                </span>
                <ChevronDown size={12} className="tf-hide-sm" />
              </button>

              {openMenu === 'profile' && (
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
                        setOpenMenu(null);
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
                            setOpenMenu(null);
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
                            setOpenMenu(null);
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

            {/* Mobile Drawer Trigger */}
            <button
              type="button"
              className="tf-mobile-toggle"
              onClick={() => setMobileNavOpen((v) => !v)}
              aria-expanded={mobileNavOpen}
              aria-label={mobileNavOpen ? 'Close navigation menu' : 'Open navigation menu'}
            >
              {mobileNavOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
          </div>
        </div>

        {/* Mobile Responsive Navigation Drawer */}
        {mobileNavOpen && (
          <div className="tf-mobile-drawer" role="dialog" aria-label="Mobile Navigation">
            <div className="tf-mobile-drawer-inner">
              <div className="tf-mobile-utility-row">
                <button
                  type="button"
                  className={`tf-pill ${statusClass}`}
                  onClick={refreshHealth}
                >
                  <span className="status-dot" />
                  <span>{statusText} ({activeModulesReady}/3)</span>
                  <RefreshCw size={11} />
                </button>
                <button
                  type="button"
                  className="tf-pill"
                  onClick={() => {
                    setMobileNavOpen(false);
                    setCustomizerOpen(true);
                  }}
                >
                  <Palette size={13} />
                  <span>Customize Theme</span>
                </button>
              </div>
              {TOP_NAV_STRUCTURE.map((entry) => {
                if (entry.type === 'link') {
                  const Icon = entry.icon;
                  const active = activePage === entry.id;
                  return (
                    <button
                      key={entry.id}
                      type="button"
                      className={`tf-mobile-link ${active ? 'active' : ''}`}
                      onClick={() => handleSelectPage(entry.id)}
                    >
                      <Icon size={16} />
                      <span>{entry.label}</span>
                    </button>
                  );
                }
                return (
                  <div key={entry.id} className="tf-mobile-group">
                    <div className="tf-mobile-group-title">{entry.label}</div>
                    <div className="tf-mobile-group-items">
                      {entry.items.map((item) => {
                        const ItemIcon = item.icon;
                        const active = activePage === item.id;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            className={`tf-mobile-link ${active ? 'active' : ''}`}
                            onClick={() => handleSelectPage(item.id)}
                          >
                            <ItemIcon size={16} />
                            <span>{item.label}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </header>

      {/* Main Content Container */}
      <main className="main-content">
        {/* Sub-header active context strip (subtle, crisp, commercial breadcrumb) */}
        <div className="tf-context-strip">
          <div className="tf-context-left">
            <span className="tf-context-kicker">THREATFUSION WORKSPACE</span>
            <span className="tf-context-sep">/</span>
            <span className="tf-context-current">{activeItem.label}</span>
          </div>
          <span className="tf-context-desc">{activeItem.desc}</span>
        </div>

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

      <ThemeCustomizerModal open={customizerOpen} onClose={() => setCustomizerOpen(false)} />
    </div>
  );
}
