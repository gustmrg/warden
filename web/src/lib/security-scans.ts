import type { TagTone } from '@/components/tags'
import type {
  SecurityFindingCategory,
  SecurityScanSource,
  SecurityScanStatus,
  TargetEnvironment,
  TargetScanProfile,
} from '@/types/domain'

export const SCAN_PROFILE_LABEL: Record<TargetScanProfile, string> = {
  http_tls: 'Passive HTTP/TLS',
  zap_baseline: 'OWASP ZAP Baseline',
  zap_api: 'OWASP ZAP API',
}

export const SCAN_SOURCE_LABEL: Record<SecurityScanSource, string> = {
  sarif: 'SARIF push',
  http_tls: 'HTTP/TLS audit',
  zap_baseline: 'ZAP Baseline',
  zap_api: 'ZAP API',
}

export const SCAN_STATUS_LABEL: Record<SecurityScanStatus, string> = {
  queued: 'Queued',
  running: 'Running',
  succeeded: 'Succeeded',
  failed: 'Failed',
  cancelled: 'Cancelled',
}

export const SCAN_STATUS_TONE: Record<SecurityScanStatus, TagTone> = {
  queued: 'muted',
  running: 'info',
  succeeded: 'ok',
  failed: 'danger',
  cancelled: 'warn',
}

export const CATEGORY_LABEL: Record<SecurityFindingCategory, string> = {
  posture: 'Posture',
  dast: 'DAST',
  sast: 'SAST',
  secret: 'Secret',
  misconfig: 'Misconfig',
}

export const ENVIRONMENT_LABEL: Record<TargetEnvironment, string> = {
  staging: 'Staging',
  production: 'Production',
}

export function extractTargetHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname
  } catch {
    return rawUrl
  }
}
