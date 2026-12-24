import type { ReactNode } from 'react'
import type { Snapshot } from '../api'
import type { SseStatus } from '../sse'
import { formatUptime } from '../format'
import { useI18n } from '../i18n'
import { useTheme } from '../theme'
import type { ThemeMode } from '../theme'

const NAV_ITEMS = [
  { route: 'overview', labelKey: 'nav.overview', hash: '#/' },
  { route: 'nodes', labelKey: 'nav.nodes', hash: '#/nodes' },
  { route: 'tunnels', labelKey: 'nav.tunnels', hash: '#/tunnels' },
  { route: 'logs', labelKey: 'nav.logs', hash: '#/logs' },
  { route: 'install', labelKey: 'nav.install', hash: '#/install' },
] as const

const THEME_OPTIONS: { mode: ThemeMode; labelKey: 'theme.system' | 'theme.light' | 'theme.dark' }[] = [
  { mode: 'system', labelKey: 'theme.system' },
  { mode: 'light', labelKey: 'theme.light' },
  { mode: 'dark', labelKey: 'theme.dark' },
]

function NavIcon({ route }: { route: string }) {
  switch (route) {
    case 'nodes':
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect x="2" y="2.5" width="12" height="4" rx="1" stroke="currentColor" strokeWidth="1.4" />
          <rect x="2" y="9.5" width="12" height="4" rx="1" stroke="currentColor" strokeWidth="1.4" />
          <circle cx="4.6" cy="4.5" r="0.8" fill="currentColor" />
          <circle cx="4.6" cy="11.5" r="0.8" fill="currentColor" />
        </svg>
      )
    case 'tunnels':
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path d="M2 8h12" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          <path
            d="M5 5l3 3-3 3M10.5 5l-3 3 3 3"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      )
    case 'logs':
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path d="M3 4h10M3 8h10M3 12h7" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
        </svg>
      )
    case 'install':
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 2v8m0 0 3-3m-3 3L5 7M2.5 12.5h11"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      )
    default:
      return (
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect x="2" y="2" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.4" />
          <rect x="9" y="2" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.4" />
          <rect x="2" y="9" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.4" />
          <rect x="9" y="9" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.4" />
        </svg>
      )
  }
}

function ThemeIcon({ mode }: { mode: ThemeMode }) {
  if (mode === 'light') {
    return (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <circle cx="8" cy="8" r="3" stroke="currentColor" strokeWidth="1.4" />
        <path
          d="M8 1.6v1.6M8 12.8v1.6M1.6 8h1.6M12.8 8h1.6M3.5 3.5l1.1 1.1M11.4 11.4l1.1 1.1M12.5 3.5l-1.1 1.1M4.6 11.4l-1.1 1.1"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
      </svg>
    )
  }
  if (mode === 'dark') {
    return (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path
          d="M13.2 9.8A5.6 5.6 0 016.2 2.8a5.6 5.6 0 107 7z"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinejoin="round"
        />
      </svg>
    )
  }
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <rect x="2" y="3" width="12" height="8.5" rx="1.2" stroke="currentColor" strokeWidth="1.4" />
      <path d="M5.5 14h5M8 11.5V14" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
    </svg>
  )
}

export interface LayoutProps {
  snapshot: Snapshot | null
  sseStatus: SseStatus
  route: string
  children: ReactNode
}

export function Layout({ snapshot, sseStatus, route, children }: LayoutProps) {
  const { t, lang, toggleLang } = useI18n()
  const { mode, setMode } = useTheme()
  const host = snapshot?.host ?? null

  const sseTitle = sseStatus.connected
    ? t('status.liveTitle')
    : sseStatus.retryInMs !== undefined
      ? t('status.retryTitle', { secs: Math.ceil(sseStatus.retryInMs / 1000) })
      : t('status.retryingTitle')

  return (
    <div className="app">
      <aside className="sidebar">
        <nav className="nav" aria-label={t('nav.aria')}>
          {NAV_ITEMS.map((item) => {
            const active = route === item.route
            return (
              <a
                key={item.route}
                href={item.hash}
                className={`nav-item${active ? ' active' : ''}`}
                aria-current={active ? 'page' : undefined}
                onClick={(event) => {
                  event.preventDefault()
                  window.location.hash = item.hash
                }}
              >
                <span className="nav-icon">
                  <NavIcon route={item.route} />
                </span>
                {t(item.labelKey)}
              </a>
            )
          })}
        </nav>
        <div className="sidebar-footer">
          <div className="footer-label">{t('sidebar.serviceGuid')}</div>
          <div className="sidebar-guid">{host ? host.service_guid : '—'}</div>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="topbar-meta">
            <div className="topbar-readout topbar-readout-uptime">
              <span className="readout-label">{t('topbar.uptime')}</span>
              <span className="readout-value">{host ? formatUptime(host.uptime_secs) : '—'}</span>
            </div>
            <span
              className={`sse-status ${sseStatus.connected ? 'connected' : 'disconnected'}`}
              role="status"
              title={sseTitle}
            >
              <span className="dot" aria-hidden="true" />
              {sseStatus.connected ? t('status.live') : t('status.reconnecting')}
            </span>
            <div className="topbar-controls">
              <div className="seg-control" role="group" aria-label={t('theme.aria')}>
                {THEME_OPTIONS.map((option) => (
                  <button
                    key={option.mode}
                    type="button"
                    className={`seg-btn${mode === option.mode ? ' active' : ''}`}
                    aria-label={t(option.labelKey)}
                    aria-pressed={mode === option.mode}
                    title={t(option.labelKey)}
                    onClick={() => setMode(option.mode)}
                  >
                    <ThemeIcon mode={option.mode} />
                  </button>
                ))}
              </div>
              <button
                type="button"
                className="lang-btn"
                onClick={toggleLang}
                title={t('lang.toggle')}
                aria-label={t('lang.toggle')}
              >
                {lang === 'en' ? '中文' : 'EN'}
              </button>
            </div>
          </div>
        </header>
        <main className="content">{children}</main>
      </div>
    </div>
  )
}
