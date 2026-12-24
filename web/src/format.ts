import type { Lang } from './i18n'

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB'] as const

function pad2(value: number): string {
  return value < 10 ? `0${value}` : String(value)
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  let value = n
  let unitIndex = 0
  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024
    unitIndex += 1
  }
  if (unitIndex === 0) return `${Math.round(value)} B`
  const decimals = value >= 100 ? 1 : 2
  const text = Number(value.toFixed(decimals)).toString()
  return `${text} ${BYTE_UNITS[unitIndex]}`
}

export function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`
}

export function formatDuration(secs: number): string {
  const total = Number.isFinite(secs) ? Math.max(0, Math.floor(secs)) : 0
  if (total >= 3600) {
    const hours = Math.floor(total / 3600)
    const minutes = Math.floor((total % 3600) / 60)
    return `${hours}h ${pad2(minutes)}m`
  }
  if (total >= 60) {
    const minutes = Math.floor(total / 60)
    const seconds = total % 60
    return `${minutes}m ${pad2(seconds)}s`
  }
  return `${total}s`
}

export function formatUptime(secs: number): string {
  return formatDuration(secs)
}

export function formatTime(ms: number): string {
  const date = new Date(ms)
  if (Number.isNaN(date.getTime())) return '—'
  const year = String(date.getFullYear()).padStart(4, '0')
  return `${year}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`
}

export function formatRelativeTime(
  ms: number | null,
  lang: Lang,
  now: number = Date.now(),
): string {
  if (ms === null) return '—'
  const diffMs = now - ms
  if (!Number.isFinite(diffMs)) return '—'
  if (diffMs < 1000) return lang === 'zh' ? '刚刚' : 'just now'
  const secs = Math.floor(diffMs / 1000)
  if (secs < 60) return lang === 'zh' ? `${secs} 秒前` : `${secs}s ago`
  const minutes = Math.floor(secs / 60)
  if (minutes < 60) return lang === 'zh' ? `${minutes} 分钟前` : `${minutes}m ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return lang === 'zh' ? `${hours} 小时前` : `${hours}h ago`
  const days = Math.floor(hours / 24)
  return lang === 'zh' ? `${days} 天前` : `${days}d ago`
}
