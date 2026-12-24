export type UnlistenFn = () => void

interface TauriGlobal {
  core: {
    invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>
  }
  event: {
    listen<T>(event: string, handler: (event: { payload: T }) => void): Promise<UnlistenFn>
  }
}

declare global {
  interface Window {
    __TAURI__?: TauriGlobal
  }
}

export function hasTauri(): boolean {
  return typeof window !== 'undefined' && typeof window.__TAURI__ !== 'undefined'
}

export async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const tauri = window.__TAURI__
  if (!tauri) throw new Error('Tauri runtime unavailable')
  return tauri.core.invoke<T>(cmd, args)
}

export async function listen<T>(
  event: string,
  handler: (payload: T) => void,
): Promise<UnlistenFn> {
  const tauri = window.__TAURI__
  if (!tauri) throw new Error('Tauri runtime unavailable')
  return tauri.event.listen<T>(event, (e) => handler(e.payload))
}
