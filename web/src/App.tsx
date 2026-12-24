import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { fetchHistory, fetchLogs, fetchState } from './api'
import type { LogEntry, Sample, Snapshot } from './api'
import { subscribeEvents } from './sse'
import type { SseStatus } from './sse'
import { Layout } from './layout/Layout'
import { Overview } from './pages/Overview'
import { Nodes } from './pages/Nodes'
import { Tunnels } from './pages/Tunnels'
import { Logs } from './pages/Logs'
import { Install } from './pages/Install'

const HISTORY_LIMIT = 300
const LOG_LIMIT = 1000
const INITIAL_HISTORY_SECONDS = 300
const INITIAL_LOG_LIMIT = 500

type Route = 'overview' | 'nodes' | 'tunnels' | 'logs' | 'install'

function routeFromHash(hash: string): Route {
  const path = hash.replace(/^#\/?/, '').split(/[?#]/)[0].replace(/\/+$/, '')
  switch (path) {
    case 'nodes':
      return 'nodes'
    case 'tunnels':
      return 'tunnels'
    case 'logs':
      return 'logs'
    case 'install':
      return 'install'
    default:
      return 'overview'
  }
}

function renderPage(
  route: Route,
  snapshot: Snapshot | null,
  history: Sample[],
  logs: LogEntry[],
  refresh: () => void,
): ReactNode {
  switch (route) {
    case 'nodes':
      return <Nodes snapshot={snapshot} refresh={refresh} />
    case 'tunnels':
      return <Tunnels snapshot={snapshot} />
    case 'logs':
      return <Logs logs={logs} />
    case 'install':
      return <Install />
    case 'overview':
      return <Overview snapshot={snapshot} history={history} />
  }
}

export default function App() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [history, setHistory] = useState<Sample[]>([])
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [sseStatus, setSseStatus] = useState<SseStatus>({ connected: false })
  const [route, setRoute] = useState<Route>(() => routeFromHash(window.location.hash))

  useEffect(() => {
    const handleHashChange = () => setRoute(routeFromHash(window.location.hash))
    window.addEventListener('hashchange', handleHashChange)
    return () => window.removeEventListener('hashchange', handleHashChange)
  }, [])

  useEffect(() => {
    let cancelled = false

    const loadSnapshot = () => {
      fetchState()
        .then((data) => {
          if (!cancelled) setSnapshot(data)
        })
        .catch(() => {})
    }
    const loadHistory = () => {
      fetchHistory(INITIAL_HISTORY_SECONDS)
        .then((data) => {
          if (!cancelled) setHistory(data)
        })
        .catch(() => {})
    }
    const loadLogs = () => {
      fetchLogs({ limit: INITIAL_LOG_LIMIT })
        .then((data) => {
          if (!cancelled) setLogs(data)
        })
        .catch(() => {})
    }

    loadSnapshot()
    loadHistory()
    loadLogs()

    const unsubscribe = subscribeEvents({
      onEvent: (event) => {
        if (cancelled) return
        if (event.type === 'snapshot') {
          const data = event.data
          setSnapshot(data)
          const sample: Sample = {
            ts_ms: data.ts_ms,
            active_tunnels: data.rates.active_tunnels,
            up_bps: data.rates.up_bps,
            down_bps: data.rates.down_bps,
          }
          setHistory((prev) => [...prev, sample].slice(-HISTORY_LIMIT))
        } else {
          setLogs((prev) => [...prev, event.data].slice(-LOG_LIMIT))
        }
      },
      onReconnected: () => {
        loadSnapshot()
        loadHistory()
        loadLogs()
      },
      onStatus: (status) => {
        if (!cancelled) setSseStatus(status)
      },
    })

    return () => {
      cancelled = true
      unsubscribe()
    }
  }, [])

  const refresh = () => {
    fetchState()
      .then(setSnapshot)
      .catch(() => {})
  }

  return (
    <Layout snapshot={snapshot} sseStatus={sseStatus} route={route}>
      {renderPage(route, snapshot, history, logs, refresh)}
    </Layout>
  )
}
