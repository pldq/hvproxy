import { useMemo } from 'react'
import type { Sample, Snapshot } from '../api'
import { formatBytes, formatRate, formatRelativeTime } from '../format'
import { useI18n } from '../i18n'
import { useTheme } from '../theme'
import { LineChart } from '../components/Charts'
import type { LineSeries } from '../components/Charts'
import { ModeBadge } from '../components/ModeBadge'

export interface OverviewProps {
  snapshot: Snapshot | null
  history: Sample[]
}

const CHART_POINTS = 300
const TUNNEL_POINTS = 12

export function Overview({ snapshot, history }: OverviewProps) {
  const { t, lang } = useI18n()
  const { resolved } = useTheme()
  const recent = useMemo(() => history.slice(-CHART_POINTS), [history])
  const recentTunnels = useMemo(() => history.slice(-TUNNEL_POINTS), [history])

  const upColor = resolved === 'dark' ? '#8fa4ff' : '#2b4fe0'
  const downColor = resolved === 'dark' ? '#35d0a0' : '#0f7a5c'
  const activeColor = resolved === 'dark' ? '#f0b04a' : '#b06f00'

  const rateSeries = useMemo<LineSeries[]>(
    () => [
      {
        name: t('overview.upload'),
        color: upColor,
        points: recent.map((h) => [h.ts_ms, h.up_bps]),
      },
      {
        name: t('overview.download'),
        color: downColor,
        points: recent.map((h) => [h.ts_ms, h.down_bps]),
      },
    ],
    [recent, t, upColor, downColor],
  )

  const activeSeries = useMemo<LineSeries[]>(
    () => [
      {
        name: t('overview.activeConnections'),
        color: activeColor,
        points: recentTunnels.map((h) => [h.ts_ms, h.active_tunnels]),
      },
    ],
    [recentTunnels, activeColor, t],
  )

  if (!snapshot) {
    return (
      <section className="page">
        <div className="page-head">
          <h1 className="page-title">{t('overview.title')}</h1>
        </div>
        <div className="panel empty">{t('overview.loading')}</div>
      </section>
    )
  }

  const { rates, agents, host } = snapshot
  const onlineCount = agents.length
  const ruleCount = agents.reduce((sum, a) => sum + a.config.rules.length, 0)
  const totalBytesUp = agents.reduce((sum, a) => sum + a.bytes_up_total, 0)
  const totalBytesDown = agents.reduce((sum, a) => sum + a.bytes_down_total, 0)
  const upstream = host.default_upstream_proxy ?? t('common.direct')

  return (
    <section className="page page-overview">
      <div className="page-head">
        <h1 className="page-title">{t('overview.title')}</h1>
        <div className="page-head-meta">{t('overview.defaultUpstream', { value: upstream })}</div>
      </div>

      <div className="bus-monitor" role="group" aria-label={t('overview.busAria')}>
        <div className="bus-monitor-head">
          <span className="monitor-label">{t('overview.monitorTitle')}</span>
          <span className="monitor-live">
            <span className="pulse-dot" aria-hidden="true" />
            {t('overview.monitorWindow')}
          </span>
        </div>
        <div className="bus-monitor-body">
          <div className="rate-stack">
            <div className="rate-readout">
              <div className="rate-name">
                <span className="rate-dir up" aria-hidden="true">
                  ↑
                </span>
                {t('overview.uploadRate')}
              </div>
              <div className="rate-value">{formatRate(rates.up_bps)}</div>
            </div>
            <div className="rate-readout">
              <div className="rate-name">
                <span className="rate-dir down" aria-hidden="true">
                  ↓
                </span>
                {t('overview.downloadRate')}
              </div>
              <div className="rate-value">{formatRate(rates.down_bps)}</div>
            </div>
            <div className="monitor-strip">
              <div className="monitor-stat">
                <span>{t('overview.activeTunnels')}</span>
                <strong>{rates.active_tunnels}</strong>
              </div>
              <div className="monitor-stat">
                <span>{t('overview.onlineNodes')}</span>
                <strong>{onlineCount}</strong>
              </div>
              <div className="monitor-stat">
                <span>{t('overview.rules')}</span>
                <strong>{ruleCount}</strong>
              </div>
            </div>
          </div>
          <div className="scope">
            <div className="scope-caption">{t('overview.rateScope')}</div>
            <LineChart series={rateSeries} valueFormat={formatRate} height={180} instrument />
          </div>
        </div>
      </div>

      <div className="overview-grid">
        <div className="panel overview-panel">
          <div className="panel-head">
            <h2 className="panel-title">{t('overview.totals')}</h2>
          </div>
          <div className="panel-body totals-body">
            <div className="stat-strip">
              <div className="stat-tile">
                <span className="stat-label">{t('overview.upload')}</span>
                <strong className="stat-value">{formatBytes(totalBytesUp)}</strong>
              </div>
              <div className="stat-tile">
                <span className="stat-label">{t('overview.download')}</span>
                <strong className="stat-value">{formatBytes(totalBytesDown)}</strong>
              </div>
            </div>
            <div className="panel-note">{t('overview.totalsNote')}</div>
          </div>
        </div>

        <div className="panel overview-panel overview-chart-panel">
          <div className="panel-head">
            <h2 className="panel-title">{t('overview.activeConnections')}</h2>
            <span className="panel-tag">{t('overview.activeTag')}</span>
          </div>
          <div className="panel-body chart chart-fill">
            <LineChart series={activeSeries} valueFormat={String} height="100%" />
          </div>
        </div>

        <div className="panel overview-panel overview-nodes">
          <div className="panel-head">
            <h2 className="panel-title">{t('overview.nodeStatus')}</h2>
            <span className="panel-tag">{t('overview.nodeCount', { count: agents.length })}</span>
          </div>
          {agents.length === 0 ? (
            <div className="empty overview-empty">
              <div className="empty-title">{t('overview.noNodesTitle')}</div>
              <div className="empty-hint">{t('overview.noNodesHint')}</div>
            </div>
          ) : (
            <div className="table-scroll">
              <table className="table">
                <thead>
                  <tr>
                    <th>{t('overview.col.hostname')}</th>
                    <th>{t('overview.col.nodeId')}</th>
                    <th>{t('overview.col.mode')}</th>
                    <th>{t('overview.col.status')}</th>
                    <th>{t('overview.col.lastSeen')}</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.map((agent) => (
                    <tr key={agent.node_id}>
                      <td title={agent.hostname ?? undefined}>{agent.hostname ?? '—'}</td>
                      <td className="mono node-id-cell" title={agent.node_id}>
                        {agent.node_id}
                      </td>
                      <td>
                        {agent.config.rules.length === 0 ? (
                          <span className="muted">—</span>
                        ) : (
                          <div className="badge-stack">
                            {agent.config.rules.map((rule) => (
                              <ModeBadge key={rule.id} mode={rule.mode} />
                            ))}
                          </div>
                        )}
                      </td>
                      <td>
                        <span className="badge ok">{t('common.online')}</span>
                      </td>
                      <td className="muted">
                        {formatRelativeTime(agent.last_seen_ms, lang)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
