import { useCallback, useEffect, useState } from 'react'
import { fetchInstallInfo, fetchInstallScript, rotateInstallToken } from '../api'
import type { InstallInfo } from '../api'
import { formatBytes } from '../format'
import { useI18n } from '../i18n'

function defaultHostTarget(data: InstallInfo): string {
  if (data.host_addresses.length > 0) return data.host_addresses[0]
  if (data.detected_host) return `${data.detected_host}:${data.bind_port}`
  return ''
}

export function Install() {
  const { t } = useI18n()
  const [info, setInfo] = useState<InstallInfo | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [scriptUrl, setScriptUrl] = useState('')
  const [command, setCommand] = useState('')
  const [host, setHost] = useState('')
  const [copied, setCopied] = useState<string | null>(null)

  const loadScript = useCallback(async (targetHost?: string) => {
    const scriptRes = await fetchInstallScript(targetHost || undefined)
    setScriptUrl(scriptRes.url)
    setCommand(scriptRes.command)
  }, [])

  const load = useCallback(
    async (targetHost?: string) => {
      setError(null)
      try {
        const data = await fetchInstallInfo()
        setInfo(data)
        const defaultTarget = defaultHostTarget(data)
        if (!targetHost) setHost(defaultTarget)
        await loadScript(targetHost || defaultTarget || undefined)
      } catch (e) {
        setInfo(null)
        setError(e instanceof Error ? e.message : String(e))
      }
    },
    [loadScript],
  )

  useEffect(() => {
    void load()
  }, [load])

  async function rotateToken() {
    setBusy(true)
    setError(null)
    try {
      const result = await rotateInstallToken()
      setInfo(result.info)
      await loadScript(host.trim() || defaultHostTarget(result.info) || undefined)
      setCopied(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  async function reloadScript() {
    setError(null)
    try {
      await loadScript(host.trim() || undefined)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  function copyText(kind: string, text: string) {
    if (!text) return
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopied(kind)
        window.setTimeout(() => setCopied(null), 1600)
      })
      .catch(() => {})
  }

  const hostAddresses =
    info && info.host_addresses.length > 0
      ? info.host_addresses
      : info?.listen_addr
        ? [info.listen_addr]
        : info
          ? [info.bind]
          : []

  return (
    <section className="page page-install">
      <div className="page-head">
        <h1 className="page-title">{t('install.title')}</h1>
        <div className="page-head-meta">
          {info
            ? info.listening
              ? t('install.status.listening')
              : info.service_error
                ? t('install.status.error')
                : t('install.status.stopped')
            : t('install.status.unavailable')}
        </div>
      </div>

      <div className="install-layout">
        <div className="panel install-auth-panel">
          <div className="panel-head">
            <h2 className="panel-title">{t('install.authTitle')}</h2>
            <span className="panel-tag">{t('install.authTag')}</span>
          </div>
          <div className="panel-body">
            {info ? (
              <>
                <div className="install-current-token">
                  <div className="install-current-token-head">
                    <span className="field-label">{t('install.currentToken')}</span>
                    <button
                      type="button"
                      className="btn install-copy"
                      onClick={() => copyText('token', info.install_token)}
                    >
                      {copied === 'token' ? t('install.copied') : t('install.copy')}
                    </button>
                  </div>
                  <code className="install-current-token-value">{info.install_token}</code>
                  <p className="panel-note">{t('install.currentTokenNote')}</p>
                </div>
                <div className="install-auth-actions">
                  <button type="button" className="btn" disabled={busy} onClick={() => void rotateToken()}>
                    {t('install.rotate')}
                  </button>
                </div>
              </>
            ) : null}
            {error ? (
              <div className="form-error install-error" role="alert">
                {error}
              </div>
            ) : null}
          </div>
        </div>

        {info ? (
          <div className="panel install-service-panel">
            <div className="panel-head">
              <h2 className="panel-title">{t('install.serviceTitle')}</h2>
              <span className="panel-tag">{info.bind}</span>
            </div>
            <div className="panel-body">
              {info.service_error ? (
                <div className="form-error install-error" role="alert">
                  {info.service_error}
                </div>
              ) : null}
              <dl className="install-meta">
                <dt>{t('install.meta.listen')}</dt>
                <dd className="install-addresses">
                  <ul className="install-address-list">
                    {hostAddresses.map((addr, index) => {
                      const copyKey = `address-${index}`
                      return (
                        <li className="install-address-item" key={addr}>
                          <span className="mono">{addr}</span>
                          <button
                            type="button"
                            className="btn install-copy"
                            onClick={() => copyText(copyKey, addr)}
                          >
                            {copied === copyKey ? t('install.copied') : t('install.copy')}
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                </dd>
                <dt>{t('install.meta.agent')}</dt>
                <dd>
                  {info.agent_available
                    ? `${info.agent_filename} · ${formatBytes(info.agent_size)}`
                    : t('install.meta.agentMissing')}
                </dd>
                <dt>{t('install.meta.version')}</dt>
                <dd>v{info.agent_version}</dd>
                <dt>{t('install.meta.sha256')}</dt>
                <dd className="install-hash">{info.agent_sha256 ?? '—'}</dd>
                <dt>{t('install.meta.guid')}</dt>
                <dd className="install-hash">{info.service_guid}</dd>
              </dl>
              {info.agent_error ? (
                <div className="form-error install-error" role="alert">
                  {info.agent_error}
                </div>
              ) : null}

              <div className="install-section">
                <div className="install-section-head">
                  <h3 className="install-section-title">{t('install.commandTitle')}</h3>
                  <span className="panel-tag">{t('install.commandTag')}</span>
                </div>
                <div className="install-host-row">
                  <label className="field">
                    <span className="field-label">{t('install.hostLabel')}</span>
                    <input
                      className="input"
                      value={host}
                      placeholder={info.host_addresses[0] ?? '192.168.1.10:18081'}
                      onChange={(event) => setHost(event.target.value)}
                    />
                  </label>
                  <button type="button" className="btn" onClick={() => void reloadScript()}>
                    {t('install.regenerate')}
                  </button>
                </div>
                <p className="panel-note">{t('install.commandNote')}</p>
                {info.listening ? (
                  <>
                    <div className="install-cmd-block">
                      <div className="install-cmd-head">
                        <span>{t('install.cmd.ps')}</span>
                        <button
                          type="button"
                          className="btn install-copy"
                          onClick={() => copyText('command', command)}
                        >
                          {copied === 'command' ? t('install.copied') : t('install.copy')}
                        </button>
                      </div>
                      <pre className="install-pre" title={command}>
                        {command}
                      </pre>
                    </div>
                    <div className="install-cmd-block">
                      <div className="install-cmd-head">
                        <span>{t('install.cmd.url')}</span>
                        <button
                          type="button"
                          className="btn install-copy"
                          onClick={() => copyText('url', scriptUrl)}
                        >
                          {copied === 'url' ? t('install.copied') : t('install.copy')}
                        </button>
                      </div>
                      <pre className="install-pre">{scriptUrl}</pre>
                    </div>
                  </>
                ) : (
                  <div className="install-closed-hint">{t('install.closedHint')}</div>
                )}
              </div>
            </div>
          </div>
        ) : null}
      </div>
    </section>
  )
}
