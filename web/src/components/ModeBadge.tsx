import type { TunnelMode } from '../api'
import { useI18n } from '../i18n'

export const MODE_ORDER: TunnelMode[] = ['local', 'remote', 'proxy']

export function ModeBadge({ mode }: { mode: TunnelMode }) {
  const { t } = useI18n()
  return (
    <span className={`badge mode-badge mode-${mode}`}>
      {t(`common.modeShort.${mode}` as const)}
    </span>
  )
}
