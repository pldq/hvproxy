import { useCallback, useEffect, useRef, useState } from 'react'
import type { FormEvent, TransitionEvent } from 'react'
import { putAgentConfig } from '../api'
import type {
  AgentView,
  HostListenerView,
  HostView,
  RuleConfig,
  Snapshot,
  TunnelMode,
} from '../api'
import { formatBytes } from '../format'
import { useI18n } from '../i18n'
import { ModeBadge, MODE_ORDER } from '../components/ModeBadge'

export interface NodesProps {
  snapshot: Snapshot | null
  refresh: () => void
}

function isValidPort(text: string): boolean {
  if (!/^\d{1,5}$/.test(text)) return false
  const port = Number(text)
  return port >= 1 && port <= 65535
}

function isValidSocketAddr(value: string): boolean {
  if (value === '' || /[\s\u0000-\u001f\u007f]/.test(value)) return false
  if (value.startsWith('[')) {
    const end = value.indexOf(']')
    if (end <= 1 || value[end + 1] !== ':') return false
    const host = value.slice(1, end)
    if (!host.includes(':') || !/^[0-9a-fA-F:.]+$/.test(host)) return false
    return isValidPort(value.slice(end + 2))
  }
  const colon = value.lastIndexOf(':')
  if (colon <= 0) return false
  const host = value.slice(0, colon)
  const parts = host.split('.')
  if (parts.length !== 4) return false
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false
    const n = Number(part)
    if (n < 0 || n > 255) return false
  }
  return isValidPort(value.slice(colon + 1))
}

function isValidHostPort(value: string): boolean {
  if (value === '' || /[\s\u0000-\u001f\u007f]/.test(value)) return false
  if (value.startsWith('[')) {
    const end = value.indexOf(']')
    if (end <= 1 || value[end + 1] !== ':') return false
    const host = value.slice(1, end)
    if (!host.includes(':') || !/^[0-9a-fA-F:.]+$/.test(host)) return false
    return isValidPort(value.slice(end + 2))
  }
  const colon = value.lastIndexOf(':')
  if (colon <= 0) return false
  const host = value.slice(0, colon)
  if (host.includes(':') || host.includes('/') || host.includes('@')) return false
  if (!/^[A-Za-z0-9.-]+$/.test(host)) return false
  if (host.startsWith('.') || host.endsWith('.') || host.includes('..')) return false
  return isValidPort(value.slice(colon + 1))
}

function isValidUpstreamProxy(value: string): boolean {
  const match = /^http:\/\/(\[[^\]]+\]|[^/:?#@\s]+):(\d{1,5})\/?$/.exec(value)
  if (!match) return false
  return isValidPort(match[2])
}

function modeNeedsTarget(mode: TunnelMode): boolean {
  return mode === 'local' || mode === 'remote'
}

function listenOwner(mode: TunnelMode): 'host' | 'agent' {
  return mode === 'local' ? 'host' : 'agent'
}

interface RuleDraft {
  /** Local React key so reordering/removal never collides. */
  key: string
  id: string
  name: string
  mode: TunnelMode
  listenAddr: string
  targetAddr: string
  upstreamProxy: string
  enabled: boolean
}

function toDrafts(rules: RuleConfig[]): RuleDraft[] {
  return rules.map((rule, index) => ({
    key: `${rule.id}-${index}`,
    id: rule.id,
    name: rule.name ?? '',
    mode: rule.mode,
    listenAddr: rule.listen_addr,
    targetAddr: rule.target_addr ?? '',
    upstreamProxy: rule.upstream_proxy ?? '',
    enabled: rule.enabled,
  }))
}

function nextRuleId(existing: string[]): string {
  const used = new Set(existing)
  for (let n = 1; ; n += 1) {
    const id = `rule-${n}`
    if (!used.has(id)) return id
  }
}

function draftKey(): string {
  return `new-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
}

interface RuleEditorProps {
  index: number
  rule: RuleDraft
  host: HostView
  hostListener: HostListenerView | undefined
  onChange: (patch: Partial<RuleDraft>) => void
  onRemove: () => void
}

function RuleEditor({ index, rule, host, hostListener, onChange, onRemove }: RuleEditorProps) {
  const { t } = useI18n()
  const title = rule.name.trim() || t('nodes.ruleFallback', { n: index + 1 })

  const listenField = (
    <label className="field">
      <span className="field-label">
        {rule.mode === 'local' ? t('nodes.field.hostListen') : t('nodes.field.agentListen')}
      </span>
      <input
        className="input mono-input"
        value={rule.listenAddr}
        placeholder="0.0.0.0:8080"
        onChange={(event) => onChange({ listenAddr: event.target.value })}
      />
      <span className="hint">
        {rule.mode === 'local'
          ? t('nodes.hint.hostListen')
          : rule.mode === 'remote'
            ? t('nodes.hint.agentListenRemote')
            : t('nodes.hint.proxyListen')}
      </span>
    </label>
  )

  const targetField = (
    <label className="field">
      <span className="field-label">
        {rule.mode === 'local' ? t('nodes.field.agentTarget') : t('nodes.field.hostTarget')}
      </span>
      <input
        className="input mono-input"
        value={rule.targetAddr}
        placeholder={t('nodes.target.placeholder')}
        onChange={(event) => onChange({ targetAddr: event.target.value })}
      />
      <span className="hint">
        {rule.mode === 'local' ? t('nodes.hint.agentTarget') : t('nodes.hint.hostTarget')}
      </span>
    </label>
  )

  const upstreamField = (
    <label className="field">
      <span className="field-label">{t('nodes.field.upstream')}</span>
      <input
        className="input mono-input"
        value={rule.upstreamProxy}
        placeholder={t('nodes.upstreamPlaceholder')}
        onChange={(event) => onChange({ upstreamProxy: event.target.value })}
      />
      <span className="hint">
        {t('nodes.hint.proxyHost', {
          value: host.default_upstream_proxy ?? t('common.direct'),
        })}
      </span>
    </label>
  )

  // Host side is always rendered above the Agent side, whatever the mode.
  const hostBlock = rule.mode === 'local' ? listenField : rule.mode === 'remote' ? targetField : upstreamField
  const agentBlock = rule.mode === 'local' ? targetField : listenField

  const listenerLine = (() => {
    if (rule.mode !== 'local' || !rule.enabled) return null
    if (hostListener?.error) {
      return (
        <div className="listener-status err" role="alert">
          {t('nodes.hostListenerError', { error: hostListener.error })}
        </div>
      )
    }
    if (hostListener?.listener) {
      return (
        <div className="listener-status ok">
          {t('nodes.hostListenerBound', { addr: hostListener.listener })}
        </div>
      )
    }
    return <div className="listener-status pending">{t('nodes.hostListenerPending')}</div>
  })()

  return (
    <section
      className={`rule-card${rule.enabled ? '' : ' rule-card-disabled'}`}
      aria-label={title}
    >
      <header className="rule-card-head">
        <span className="rule-number" aria-hidden="true">
          {String(index + 1).padStart(2, '0')}
        </span>
        <input
          className="rule-name-input"
          value={rule.name}
          placeholder={t('nodes.ruleNamePlaceholder')}
          aria-label={t('nodes.ruleName')}
          onChange={(event) => onChange({ name: event.target.value })}
        />
        <label className="checkbox rule-enabled">
          <input
            type="checkbox"
            checked={rule.enabled}
            onChange={(event) => onChange({ enabled: event.target.checked })}
          />
          {t('nodes.enabled')}
        </label>
        <button
          type="button"
          className="btn icon-btn"
          onClick={onRemove}
          aria-label={t('nodes.removeRule')}
          title={t('nodes.removeRule')}
        >
          ×
        </button>
      </header>
      <div className="rule-id-line mono">#{rule.id}</div>

      <div className="mode-segment" role="radiogroup" aria-label={t('nodes.mode')}>
        {MODE_ORDER.map((option) => {
          const active = rule.mode === option
          return (
            <button
              key={option}
              type="button"
              role="radio"
              aria-checked={active}
              className={`mode-seg mode-seg-${option}${active ? ' active' : ''}`}
              onClick={() => {
                onChange({ mode: option })
              }}
            >
              <span className="mode-seg-dot" aria-hidden="true" />
              {t(`common.modeShort.${option}`)}
            </button>
          )
        })}
      </div>
      <div className="hint rule-mode-hint">{t(`nodes.mode.${rule.mode}.desc`)}</div>

      <div className="rule-sides">
        <div className="side-block side-host">
          <div className="side-head">
            <span className="side-dot" aria-hidden="true" />
            <span className="side-tag">{t('nodes.side.host')}</span>
          </div>
          {hostBlock}
        </div>
        <div className="side-link" aria-hidden="true">
          <span />
        </div>
        <div className="side-block side-agent">
          <div className="side-head">
            <span className="side-dot" aria-hidden="true" />
            <span className="side-tag">{t('nodes.side.agent')}</span>
          </div>
          {agentBlock}
        </div>
      </div>
      {listenerLine}
    </section>
  )
}

interface ConfigFormProps {
  selected: AgentView
  host: HostView
  notice: number | null
  onSaving: () => void
  onSaved: (revision: number) => void
}

function ConfigForm({ selected, host, notice, onSaving, onSaved }: ConfigFormProps) {
  const { t } = useI18n()
  const { config } = selected
  const [name, setName] = useState(config.name ?? '')
  const [rules, setRules] = useState<RuleDraft[]>(() => toDrafts(config.rules))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const updateRule = (key: string, patch: Partial<RuleDraft>) => {
    setRules((prev) => prev.map((r) => (r.key === key ? { ...r, ...patch } : r)))
    setError(null)
  }

  const addRule = () => {
    setRules((prev) => [
      ...prev,
      {
        key: draftKey(),
        id: nextRuleId(prev.map((r) => r.id)),
        name: '',
        mode: 'proxy',
        listenAddr: '',
        targetAddr: '',
        upstreamProxy: '',
        enabled: true,
      },
    ])
    setError(null)
  }

  const removeRule = (key: string) => {
    setRules((prev) => prev.filter((r) => r.key !== key))
    setError(null)
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (saving) return
    const trimmedName = name.trim()

    const prepared: RuleConfig[] = []
    const seen = new Map<string, number>()
    for (let i = 0; i < rules.length; i += 1) {
      const rule = rules[i]
      const label = rule.name.trim() || t('nodes.ruleFallback', { n: i + 1 })
      const listen = rule.listenAddr.trim()
      const target = rule.targetAddr.trim()
      const proxy = rule.upstreamProxy.trim()
      const needsTarget = modeNeedsTarget(rule.mode)

      if (listen === '') {
        setError(`${label}: ${t('nodes.error.listEmpty')}`)
        return
      }
      if (!isValidSocketAddr(listen)) {
        setError(`${label}: ${t('nodes.error.listenInvalid')}`)
        return
      }
      if (needsTarget) {
        if (target === '') {
          setError(`${label}: ${t('nodes.error.targetEmpty')}`)
          return
        }
        if (!isValidHostPort(target)) {
          setError(`${label}: ${t('nodes.error.targetInvalid')}`)
          return
        }
      }
      if (rule.mode === 'proxy' && proxy !== '' && !isValidUpstreamProxy(proxy)) {
        setError(`${label}: ${t('nodes.error.upstreamHttp')}`)
        return
      }
      if (rule.enabled) {
        const owner = listenOwner(rule.mode)
        const conflictKey = `${owner}|${listen}`
        if (seen.has(conflictKey)) {
          setError(
            `${label}: ${t('nodes.error.listenDuplicate', {
              owner: t(`nodes.listenOwner.${owner}`),
              addr: listen,
            })}`,
          )
          return
        }
        seen.set(conflictKey, i)
      }

      prepared.push({
        id: rule.id,
        name: rule.name.trim() === '' ? null : rule.name.trim(),
        mode: rule.mode,
        listen_addr: listen,
        target_addr: needsTarget ? target : null,
        upstream_proxy: rule.mode === 'proxy' && proxy !== '' ? proxy : null,
        enabled: rule.enabled,
      })
    }

    setError(null)
    onSaving()
    setSaving(true)
    try {
      const saved = await putAgentConfig(selected.node_id, {
        name: trimmedName === '' ? null : trimmedName,
        rules: prepared,
        autostart: selected.config.autostart,
      })
      onSaved(saved.revision)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form className="config-form" onSubmit={handleSubmit} noValidate>
      <div className="drawer-scroll">
        <label className="field node-name-field">
          <span className="field-label">{t('nodes.name')}</span>
          <input
            className="input"
            value={name}
            placeholder={t('nodes.namePlaceholder')}
            onChange={(event) => setName(event.target.value)}
          />
        </label>

        <div className="rules-head">
          <span className="field-label">{t('nodes.rules')}</span>
          <span className="hint">{t('nodes.rulesCount', { count: rules.length })}</span>
        </div>

        {rules.length === 0 ? (
          <div className="rules-empty">
            <div className="rules-empty-title">{t('nodes.emptyRulesTitle')}</div>
            <div className="hint">{t('nodes.emptyRulesHint')}</div>
          </div>
        ) : (
          <div className="rules-stack">
            {rules.map((rule, index) => (
              <RuleEditor
                key={rule.key}
                index={index}
                rule={rule}
                host={host}
                hostListener={selected.host_listeners.find((h) => h.rule_id === rule.id)}
                onChange={(patch) => updateRule(rule.key, patch)}
                onRemove={() => removeRule(rule.key)}
              />
            ))}
          </div>
        )}

        <button type="button" className="btn add-rule-btn" onClick={addRule}>
          <span aria-hidden="true">+</span>
          {t('nodes.addRule')}
        </button>
      </div>

      <div className="drawer-foot">
        {error ? (
          <div className="form-error" role="alert">
            {error}
          </div>
        ) : null}
        {notice !== null && !error ? (
          <div className="form-success" role="status">
            {t('nodes.noticeOnline', { revision: notice })}
          </div>
        ) : null}
        <div className="drawer-foot-actions">
          <span className="hint">{t('nodes.rulesCount', { count: rules.length })}</span>
          <span className="action-spacer" />
          <button type="submit" className="btn primary" disabled={saving}>
            {saving ? t('nodes.saving') : t('nodes.save')}
          </button>
        </div>
      </div>
    </form>
  )
}

interface ConfigDrawerProps {
  selected: AgentView
  host: HostView
  refresh: () => void
  onClose: () => void
}

function ConfigDrawer({ selected, host, refresh, onClose }: ConfigDrawerProps) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const [closing, setClosing] = useState(false)
  const closingRef = useRef(false)
  const closedRef = useRef(false)
  const asideRef = useRef<HTMLElement>(null)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const [notice, setNotice] = useState<number | null>(null)

  const finishClose = useCallback(() => {
    if (closedRef.current) return
    closedRef.current = true
    onCloseRef.current()
  }, [])

  const requestClose = useCallback(() => {
    if (closedRef.current || closingRef.current) return
    closingRef.current = true
    setClosing(true)
    setOpen(false)
  }, [])

  // Mount closed, then flip open on the next frame so the slide-in transitions.
  useEffect(() => {
    const timer = window.setTimeout(() => setOpen(true), 16)
    return () => window.clearTimeout(timer)
  }, [])

  // Fallback for reduced-motion (no transitionend) and safety when closing.
  useEffect(() => {
    if (!closing) return
    const timer = window.setTimeout(finishClose, 280)
    return () => window.clearTimeout(timer)
  }, [closing, finishClose])

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null
    asideRef.current?.focus()
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault()
        requestClose()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('keydown', onKey)
      previous?.focus?.()
    }
  }, [requestClose])

  const handleTransitionEnd = (event: TransitionEvent<HTMLElement>) => {
    if (event.target === event.currentTarget && event.propertyName === 'transform' && closingRef.current) {
      finishClose()
    }
  }

  return (
    <div className="drawer-layer">
      <div
        className={`drawer-backdrop${open ? ' open' : ''}`}
        onClick={requestClose}
        aria-hidden="true"
      />
      <aside
        ref={asideRef}
        tabIndex={-1}
        className={`config-drawer${open ? ' open' : ''}${closing ? ' closing' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby="config-drawer-title"
        onTransitionEnd={handleTransitionEnd}
      >
        <header className="drawer-head">
          <div className="drawer-title-wrap">
            <h2 className="drawer-title" id="config-drawer-title">
              {t('nodes.configTitle', { name: selected.hostname ?? selected.node_id })}
            </h2>
            <span className="config-rev">
              {t('nodes.revision', { rev: selected.config.revision })}
            </span>
          </div>
          <div className="drawer-head-actions">
            <span className="badge ok">{t('common.online')}</span>
            <button
              type="button"
              className="btn drawer-close"
              onClick={requestClose}
              aria-label={t('nodes.drawerClose')}
              title={t('nodes.drawerClose')}
            >
              {t('common.close')}
            </button>
          </div>
        </header>
        <ConfigForm
          key={`${selected.node_id}:${selected.config.revision}`}
          selected={selected}
          host={host}
          notice={notice}
          onSaving={() => setNotice(null)}
          onSaved={(revision) => {
            setNotice(revision)
            refresh()
            requestClose()
          }}
        />
      </aside>
    </div>
  )
}

function NodeRuleSummary({
  rule,
  agent,
  host,
}: {
  rule: RuleConfig
  agent: AgentView
  host: HostView
}) {
  const { t } = useI18n()
  const hostListener = agent.host_listeners.find((h) => h.rule_id === rule.id)
  const hostListens = rule.mode === 'local'

  let hostAddr: string
  let agentAddr: string
  let hostTitle: string | undefined
  if (rule.mode === 'local') {
    hostAddr = hostListener?.listener ?? rule.listen_addr
    agentAddr = rule.target_addr ?? '—'
    hostTitle = hostListener?.listener ? undefined : t('nodes.hint.hostListen')
  } else if (rule.mode === 'remote') {
    hostAddr = rule.target_addr ?? '—'
    agentAddr = rule.listen_addr
  } else {
    hostAddr = rule.upstream_proxy ?? host.default_upstream_proxy ?? t('common.direct')
    agentAddr = rule.listen_addr
    hostTitle = t('nodes.hint.proxyHost', {
      value: host.default_upstream_proxy ?? t('common.direct'),
    })
  }

  const showId = rule.name === null && agent.config.rules.length > 1

  return (
    <div className={`node-rule${rule.enabled ? '' : ' disabled'}`}>
      <div className="node-rule-head">
        <ModeBadge mode={rule.mode} />
        {rule.name ? (
          <span className="node-rule-name">{rule.name}</span>
        ) : showId ? (
          <span className="node-rule-name mono">{rule.id}</span>
        ) : null}
        {!rule.enabled ? <span className="badge off">{t('nodes.list.disabled')}</span> : null}
      </div>
      <div className="node-rule-addr addr-host" title={hostTitle ?? hostAddr}>
        <span className="addr-side">{t('nodes.list.host')}</span>
        <span className="addr-value mono">{hostAddr}</span>
      </div>
      <div className="node-rule-addr addr-agent" title={agentAddr}>
        <span className="addr-side">{t('nodes.list.agent')}</span>
        <span className="addr-value mono">{agentAddr}</span>
      </div>
      {hostListens && rule.enabled && hostListener?.error ? (
        <div className="form-error cell-error" title={hostListener.error}>
          {hostListener.error}
        </div>
      ) : null}
    </div>
  )
}

/**
 * Hold a transient apply error briefly before clearing it. Config results can
 * flap between success and failure while a flaky connection settles; without
 * hysteresis the error line would blink at the report cadence.
 */
const APPLY_ERROR_HOLD_MS = 3000

function useStickyError(error: string | null, holdMs: number): string | null {
  const [shown, setShown] = useState<string | null>(error)

  useEffect(() => {
    if (error !== null) {
      setShown(error)
      return
    }
    if (shown === null) return
    const timer = window.setTimeout(() => setShown(null), holdMs)
    return () => {
      window.clearTimeout(timer)
    }
    // Only a change of the live error restarts the hold window.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [error, holdMs])

  return shown
}

function ApplyErrorLine({ error }: { error: string | null }) {
  const shown = useStickyError(error, APPLY_ERROR_HOLD_MS)
  return (
    <div className="node-apply-error-slot">
      {shown ? (
        <div className="form-error cell-error" title={shown}>
          {shown}
        </div>
      ) : null}
    </div>
  )
}

function AutostartToggle({ agent, refresh }: { agent: AgentView; refresh: () => void }) {
  const { t } = useI18n()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const enabled = agent.config.autostart
  const name = agent.config.name ?? agent.hostname ?? agent.node_id
  const label = t('nodes.autostart.aria', { name })

  const toggle = async () => {
    if (pending) return
    setPending(true)
    setError(null)
    try {
      await putAgentConfig(agent.node_id, {
        name: agent.config.name,
        rules: agent.config.rules,
        autostart: !enabled,
      })
      refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="autostart-cell">
      <div className="autostart-control">
        <button
          type="button"
          role="switch"
          aria-checked={enabled}
          aria-label={label}
          title={label}
          className={`switch${enabled ? ' on' : ''}`}
          disabled={pending}
          onClick={() => void toggle()}
        >
          <span className="switch-thumb" aria-hidden="true" />
        </button>
        <span className="autostart-state">
          {t(enabled ? 'nodes.autostart.on' : 'nodes.autostart.off')}
        </span>
      </div>
      {error ? (
        <div className="form-error cell-error" title={error}>
          {error}
        </div>
      ) : null}
    </div>
  )
}

export function Nodes({ snapshot, refresh }: NodesProps) {
  const { t } = useI18n()
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const agents = snapshot?.agents ?? []
  const host = snapshot?.host ?? null

  useEffect(() => {
    if (selectedId && !agents.some((agent) => agent.node_id === selectedId)) {
      setSelectedId(null)
    }
  }, [agents, selectedId])

  if (!snapshot || !host) {
    return (
      <section className="page">
        <div className="page-head">
          <h1 className="page-title">{t('nodes.title')}</h1>
        </div>
        <div className="panel empty">{t('common.loading')}</div>
      </section>
    )
  }

  const selected = selectedId
    ? (agents.find((agent) => agent.node_id === selectedId) ?? null)
    : null

  return (
    <section className="page page-nodes">
      <div className="page-head">
        <h1 className="page-title">{t('nodes.title')}</h1>
        <div className="page-head-meta">
          {t('nodes.onlineSummary', { online: agents.length, total: agents.length })}
        </div>
      </div>

      <div className="nodes-layout">
        <div className="panel nodes-list-panel">
          <div className="panel-head">
            <h2 className="panel-title">{t('nodes.listTitle')}</h2>
          </div>
          {agents.length === 0 ? (
            <div className="empty nodes-empty">
              <div className="empty-title">{t('nodes.noNodesTitle')}</div>
              <div className="empty-hint">{t('nodes.noNodesHint')}</div>
            </div>
          ) : (
            <div className="table-scroll">
              <table className="table nodes-table">
                <thead>
                  <tr>
                    <th>{t('nodes.col.node')}</th>
                    <th>{t('nodes.col.forwarding')}</th>
                    <th>{t('nodes.col.activity')}</th>
                    <th>{t('nodes.col.autostart')}</th>
                    <th>{t('nodes.col.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.map((agent) => (
                    <tr
                      key={agent.node_id}
                      className={agent.node_id === selectedId ? 'selected' : ''}
                    >
                      <td>
                        <div className="node-title-line">
                          <span className="node-name">{agent.hostname ?? '—'}</span>
                          <span className="badge ok">{t('common.online')}</span>
                        </div>
                        <div className="mono node-id-cell" title={agent.node_id}>
                          {agent.node_id}
                        </div>
                        <div
                          className="hint"
                          title={`${t(
                            agent.id_source === 'vm_vmid'
                              ? 'nodes.idSource.vm'
                              : 'nodes.idSource.agent',
                          )}${agent.version ? ` · ${agent.version}` : ''}`}
                        >
                          {t(
                            agent.id_source === 'vm_vmid'
                              ? 'nodes.idSource.vm'
                              : 'nodes.idSource.agent',
                          )}
                          {agent.version ? ` · ${agent.version}` : ''}
                        </div>
                      </td>
                      <td>
                        {agent.config.rules.length === 0 ? (
                          <div className="hint">{t('nodes.list.noRules')}</div>
                        ) : (
                          <div className="node-rules">
                            {agent.config.rules.map((rule) => (
                              <NodeRuleSummary key={rule.id} rule={rule} agent={agent} host={host} />
                            ))}
                          </div>
                        )}
                        <div
                          className="hint node-applied"
                          title={t('nodes.appliedRevision', { rev: agent.applied_revision ?? '—' })}
                        >
                          {t('nodes.appliedRevision', { rev: agent.applied_revision ?? '—' })}
                        </div>
                        <ApplyErrorLine error={agent.apply_error} />
                      </td>
                      <td className="num">
                        <div>{agent.active_tunnels}</div>
                        <div
                          className="hint mono"
                          title={`${formatBytes(agent.bytes_up_total)} ↑ ${formatBytes(agent.bytes_down_total)} ↓`}
                        >
                          {formatBytes(agent.bytes_up_total)} ↑ {formatBytes(agent.bytes_down_total)} ↓
                        </div>
                      </td>
                      <td>
                        <AutostartToggle agent={agent} refresh={refresh} />
                      </td>
                      <td className="actions-cell">
                        <button
                          type="button"
                          className="btn"
                          onClick={() => setSelectedId(agent.node_id)}
                        >
                          {t('common.configure')}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {selected ? (
        <ConfigDrawer
          key={selected.node_id}
          selected={selected}
          host={host}
          refresh={refresh}
          onClose={() => setSelectedId(null)}
        />
      ) : null}
    </section>
  )
}
