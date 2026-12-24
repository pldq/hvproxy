import type { LogEntry, Snapshot } from './api'
import { hasTauri, listen } from './tauri'
import type { UnlistenFn } from './tauri'

export type SseEvent =
  | { type: 'snapshot'; data: Snapshot }
  | { type: 'log'; data: LogEntry }

export type SseStatus = {
  connected: boolean
  retryInMs?: number
}

export interface SubscribeEventsOptions {
  onEvent: (e: SseEvent) => void
  onReconnected: () => void
  onStatus: (s: SseStatus) => void
}

const INITIAL_RETRY_MS = 1000
const MAX_RETRY_MS = 15000

export function subscribeEvents(opts: SubscribeEventsOptions): () => void {
  let unlisten: UnlistenFn[] = []
  let retryTimer: ReturnType<typeof setTimeout> | null = null
  let retryDelay = INITIAL_RETRY_MS
  let hasConnected = false
  let stopped = false

  const closeListeners = () => {
    const current = unlisten
    unlisten = []
    for (const fn of current) {
      try {
        fn()
      } catch {
        // Listener already gone.
      }
    }
  }

  const scheduleRetry = (message?: unknown) => {
    if (stopped) return
    const retryInMs = retryDelay
    retryDelay = Math.min(retryDelay * 2, MAX_RETRY_MS)
    opts.onStatus({ connected: false, retryInMs })
    if (message) console.warn('hvproxy: event bridge unavailable', message)
    retryTimer = setTimeout(() => {
      retryTimer = null
      connect()
    }, retryInMs)
  }

  const connect = async () => {
    if (stopped) return
    if (!hasTauri()) {
      scheduleRetry('window.__TAURI__ is not available')
      return
    }
    try {
      const listeners = await Promise.all([
        listen<Snapshot>('hvproxy:snapshot', (data) => {
          if (!stopped) opts.onEvent({ type: 'snapshot', data })
        }),
        listen<LogEntry>('hvproxy:log', (data) => {
          if (!stopped) opts.onEvent({ type: 'log', data })
        }),
      ])
      if (stopped) {
        for (const fn of listeners) fn()
        return
      }
      unlisten = listeners
      const isReconnect = hasConnected
      hasConnected = true
      retryDelay = INITIAL_RETRY_MS
      opts.onStatus({ connected: true })
      if (isReconnect) opts.onReconnected()
    } catch (e) {
      closeListeners()
      scheduleRetry(e)
    }
  }

  void connect()

  return () => {
    stopped = true
    if (retryTimer !== null) {
      clearTimeout(retryTimer)
      retryTimer = null
    }
    closeListeners()
  }
}
