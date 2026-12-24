import { useEffect, useMemo, useRef, useState } from 'react'
import type { LogEntry, LogSource } from '../api'
import { formatTime } from '../format'
import { useI18n } from '../i18n'

export interface LogsProps {
  logs: LogEntry[]
}

type LevelFilter = '' | 'info' | 'warn' | 'error'
type SourceFilter = '' | LogSource

function normalizeLevel(level: string): string {
  const normalized = level.toLowerCase()
  if (normalized === 'warning') return 'warn'
  return normalized === '' ? 'info' : normalized
}

function levelBadgeClass(level: string): string {
  const normalized = normalizeLevel(level)
  if (normalized === 'error') return 'err'
  if (normalized === 'warn') return 'warn'
  return 'info'
}

function levelLabel(level: string): string {
  return normalizeLevel(level)
}

function sourceLabel(entry: LogEntry): string {
  if (entry.source === 'host') return 'host'
  return `agent:${entry.node_id ?? ''}`
}

export function Logs({ logs }: LogsProps) {
  const { t } = useI18n()
  const [level, setLevel] = useState<LevelFilter>('')
  const [source, setSource] = useState<SourceFilter>('')
  const [nodeId, setNodeId] = useState('')
  const [keyword, setKeyword] = useState('')
  const [paused, setPaused] = useState(false)
  const [clearTs, setClearTs] = useState<number | null>(null)
  const listRef = useRef<HTMLDivElement | null>(null)

  const nodeOptions = useMemo(() => {
    const seen = new Set<string>()
    for (const entry of logs) {
      if (entry.node_id) seen.add(entry.node_id)
    }
    return Array.from(seen)
  }, [logs])

  const rows = useMemo(() => {
    const query = keyword.toLowerCase()
    return logs.filter((entry) => {
      if (clearTs !== null && entry.ts_ms <= clearTs) return false
      if (level !== '' && normalizeLevel(entry.level) !== level) return false
      if (source !== '' && entry.source !== source) return false
      if (nodeId !== '' && entry.node_id !== nodeId) return false
      if (query !== '' && !entry.message.toLowerCase().includes(query)) return false
      return true
    })
  }, [logs, clearTs, level, source, nodeId, keyword])

  useEffect(() => {
    if (paused) return
    const el = listRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [logs, clearTs, paused])

  return (
    <section className="page page-logs">
      <div className="page-head">
        <h1 className="page-title">{t('logs.title')}</h1>
        <div className="page-head-meta">
          {t('logs.summary', { shown: rows.length, total: logs.length })}
        </div>
      </div>

      <div className="toolbar logs-toolbar">
        <select
          className="select"
          aria-label={t('logs.filterLevelAria')}
          value={level}
          onChange={(event) => setLevel(event.target.value as LevelFilter)}
        >
          <option value="">{t('logs.allLevels')}</option>
          <option value="info">info</option>
          <option value="warn">warn</option>
          <option value="error">error</option>
        </select>
        <select
          className="select"
          aria-label={t('logs.filterSourceAria')}
          value={source}
          onChange={(event) => setSource(event.target.value as SourceFilter)}
        >
          <option value="">{t('logs.allSources')}</option>
          <option value="host">host</option>
          <option value="agent">agent</option>
        </select>
        <select
          className="select"
          aria-label={t('logs.filterNodeAria')}
          value={nodeId}
          onChange={(event) => setNodeId(event.target.value)}
        >
          <option value="">{t('logs.allNodes')}</option>
          {nodeOptions.map((id) => (
            <option key={id} value={id}>
              {id}
            </option>
          ))}
        </select>
        <input
          className="input"
          aria-label={t('logs.searchAria')}
          placeholder={t('logs.searchPlaceholder')}
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
        />
        <span className="spacer" />
        <div className="toolbar-actions">
          <button type="button" className="btn" onClick={() => setPaused((prev) => !prev)}>
            {paused ? t('logs.resume') : t('logs.pause')}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              const maxTs = logs.reduce((m, e) => Math.max(m, e.ts_ms), 0)
              setClearTs(maxTs)
            }}
          >
            {t('logs.clear')}
          </button>
        </div>
      </div>

      <div className="log-console" ref={listRef}>
        {rows.length === 0 ? (
          <div className="empty empty-dark">{t('logs.empty')}</div>
        ) : (
          rows.map((entry, index) => (
            <div className="log-row" key={`${entry.ts_ms}:${index}`}>
              <span className="log-time">{formatTime(entry.ts_ms)}</span>
              <span className="log-level">
                <span className={`badge ${levelBadgeClass(entry.level)}`}>
                  {levelLabel(entry.level)}
                </span>
              </span>
              <span className="log-source" title={sourceLabel(entry)}>
                {sourceLabel(entry)}
              </span>
              <span className="log-msg">{entry.message}</span>
            </div>
          ))
        )}
      </div>
    </section>
  )
}
