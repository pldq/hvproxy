import { useEffect, useMemo, useState } from 'react'
import type { Snapshot, TunnelMode, TunnelView } from '../api'
import { formatBytes, formatDuration, formatTime } from '../format'
import { useI18n } from '../i18n'
import { ModeBadge, MODE_ORDER } from '../components/ModeBadge'

export interface TunnelsProps {
  snapshot: Snapshot | null
}

type SortKey = 'duration' | 'up' | 'down'

const EMPTY_TUNNELS: TunnelView[] = []

function targetLabel(tunnel: TunnelView): string {
  return tunnel.host.includes(':')
    ? `[${tunnel.host}]:${tunnel.port}`
    : `${tunnel.host}:${tunnel.port}`
}

function durationMs(tunnel: TunnelView, nowMs: number): number {
  return Math.max(0, nowMs - tunnel.started_at_ms)
}

function sortValue(tunnel: TunnelView, sortKey: SortKey, nowMs: number): number {
  switch (sortKey) {
    case 'up':
      return tunnel.bytes_up
    case 'down':
      return tunnel.bytes_down
    case 'duration':
      return durationMs(tunnel, nowMs)
  }
}

export function Tunnels({ snapshot }: TunnelsProps) {
  const { t } = useI18n()
  const [modeFilter, setModeFilter] = useState<'' | TunnelMode>('')
  const [vmFilter, setVmFilter] = useState('')
  const [search, setSearch] = useState('')
  const [sortKey, setSortKey] = useState<SortKey>('duration')
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  const tunnels = snapshot?.tunnels ?? EMPTY_TUNNELS

  const vmOptions = useMemo(() => {
    const seen = new Set<string>()
    for (const tunnel of tunnels) seen.add(tunnel.node_id)
    return Array.from(seen)
  }, [tunnels])

  const rows = useMemo(() => {
    const query = search.toLowerCase()
    const filtered = tunnels.filter((tunnel) => {
      if (modeFilter !== '' && tunnel.mode !== modeFilter) return false
      if (vmFilter !== '' && tunnel.node_id !== vmFilter) return false
      if (query !== '' && !targetLabel(tunnel).toLowerCase().includes(query)) return false
      return true
    })
    return filtered.sort(
      (a, b) => sortValue(b, sortKey, nowMs) - sortValue(a, sortKey, nowMs),
    )
  }, [tunnels, modeFilter, vmFilter, search, sortKey, nowMs])

  return (
    <section className="page page-tunnels">
      <div className="page-head">
        <h1 className="page-title">{t('tunnels.title')}</h1>
        <div className="page-head-meta">
          {t('tunnels.summary', { shown: rows.length, total: tunnels.length })}
        </div>
      </div>

      <div className="panel fill-panel">
        <div className="panel-head">
          <h2 className="panel-title">{t('tunnels.panelTitle')}</h2>
          <span className="panel-tag">{t('tunnels.tag')}</span>
        </div>
        <div className="toolbar flush-toolbar">
          <select
            className="select"
            aria-label={t('tunnels.filterModeAria')}
            value={modeFilter}
            onChange={(event) => setModeFilter(event.target.value as '' | TunnelMode)}
          >
            <option value="">{t('tunnels.allModes')}</option>
            {MODE_ORDER.map((mode) => (
              <option key={mode} value={mode}>
                {t(`common.mode.${mode}`)}
              </option>
            ))}
          </select>
          <select
            className="select"
            aria-label={t('tunnels.filterVmAria')}
            value={vmFilter}
            onChange={(event) => setVmFilter(event.target.value)}
          >
            <option value="">{t('tunnels.allVms')}</option>
            {vmOptions.map((nodeId) => (
              <option key={nodeId} value={nodeId}>
                {nodeId}
              </option>
            ))}
          </select>
          <input
            className="input"
            aria-label={t('tunnels.searchAria')}
            placeholder={t('tunnels.searchPlaceholder')}
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
          <select
            className="select"
            aria-label={t('tunnels.sortAria')}
            value={sortKey}
            onChange={(event) => setSortKey(event.target.value as SortKey)}
          >
            <option value="duration">{t('tunnels.sort.duration')}</option>
            <option value="up">{t('tunnels.sort.up')}</option>
            <option value="down">{t('tunnels.sort.down')}</option>
          </select>
        </div>
        {rows.length === 0 ? (
          <div className="empty panel-empty">
            <div className="empty-title">{t('tunnels.emptyTitle')}</div>
            <div className="empty-hint">{t('tunnels.emptyHint')}</div>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="table tunnels-table">
              <thead>
                <tr>
                  <th>{t('tunnels.col.hostname')}</th>
                  <th>{t('tunnels.col.mode')}</th>
                  <th>{t('tunnels.col.target')}</th>
                  <th>{t('tunnels.col.started')}</th>
                  <th>{t('tunnels.col.duration')}</th>
                  <th>{t('tunnels.col.up')}</th>
                  <th>{t('tunnels.col.down')}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((tunnel) => (
                  <tr key={tunnel.id}>
                    <td>
                      <div className="node-name">{tunnel.hostname ?? tunnel.node_id}</div>
                      {tunnel.hostname ? (
                        <div className="mono node-id-cell hint">{tunnel.node_id}</div>
                      ) : null}
                    </td>
                    <td>
                      <ModeBadge mode={tunnel.mode} />
                      {tunnel.rule_name || tunnel.rule_id ? (
                        <div className="hint tunnel-rule">
                          {tunnel.rule_name ?? tunnel.rule_id}
                        </div>
                      ) : null}
                    </td>
                    <td className="mono">{targetLabel(tunnel)}</td>
                    <td className="muted">{formatTime(tunnel.started_at_ms)}</td>
                    <td className="num">
                      {formatDuration(
                        Math.max(0, Math.floor((nowMs - tunnel.started_at_ms) / 1000)),
                      )}
                    </td>
                    <td className="num">{formatBytes(tunnel.bytes_up)}</td>
                    <td className="num">{formatBytes(tunnel.bytes_down)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  )
}
