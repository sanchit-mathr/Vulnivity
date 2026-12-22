// Vulnivity TypeScript type definitions

export type AssessmentStatus =
  | 'pending'
  | 'running'
  | 'paused'
  | 'completed'
  | 'failed'
  | 'canceled'
  | 'archived'

export type ScanProfile = 'passive' | 'standard' | 'comprehensive'

export type Environment = 'development' | 'staging' | 'production' | 'other'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'

export type ValidationStatus =
  | 'potential'
  | 'under_investigation'
  | 'confirmed'
  | 'false_positive'
  | 'not_reproducible'
  | 'accepted_risk'

export type RemediationStatus =
  | 'open'
  | 'in_progress'
  | 'fixed'
  | 'partially_fixed'
  | 'wont_fix'
  | 'deferred'

export type RetestStatus =
  | 'not_retested'
  | 'fixed'
  | 'still_vulnerable'
  | 'partially_fixed'
  | 'not_reproducible'

export interface ScopeEntry {
  id: string
  assessment_id: string
  scope_type: string
  scope_value: string
  is_allowed: boolean
  description: string | null
  created_at: string
}

export interface Assessment {
  id: string
  assessment_code: string
  name: string
  organization: string
  description: string | null
  target_url: string
  environment: Environment
  status: AssessmentStatus
  scan_profile: ScanProfile
  authorization_confirmed: boolean
  owasp_standards: string[] | null
  created_at: string
  started_at: string | null
  completed_at: string | null
  updated_at: string
  scope_entries: ScopeEntry[]
}

export interface AssessmentCreate {
  name: string
  organization: string
  target_url: string
  environment: Environment
  description?: string
  scan_profile: ScanProfile
  authorization_confirmed: boolean
  owasp_standards?: string[]
  scope_entries?: ScopeEntryCreate[]
}

export interface ScopeEntryCreate {
  scope_type: string
  scope_value: string
  is_allowed: boolean
  description?: string
}

export interface AssessmentStats {
  total: number
  running: number
  completed: number
  failed: number
  pending: number
}

export interface Finding {
  id: string
  assessment_id: string
  finding_code: string
  title: string
  description: string | null
  derived_fields?: string[]
  severity_rationale: string | null
  vulnerability_type: string | null
  severity: Severity
  cvss_version: string | null
  cvss_score: number | null
  cvss_vector: string | null
  confidence: string | null
  validation_status: ValidationStatus
  remediation_status: RemediationStatus
  retest_status: RetestStatus
  business_impact: string | null
  technical_impact: string | null
  root_cause: string | null
  reproduction_steps: string | null
  remediation_guidance: string | null
  affected_asset: string | null
  affected_endpoint: string | null
  affected_parameter: string | null
  owasp_mappings: string[] | null
  cwe_ids: string[] | null
  cve_ids: string[] | null
  references: string[] | null
  discovered_by: string | null
  validation_notes: string | null
  reviewer: string | null
  scanner_raw: Record<string, unknown> | null
  created_at: string
  updated_at: string
  validated_at: string | null
}

export interface SeverityStats {
  critical: number
  high: number
  medium: number
  low: number
  informational: number
}

export interface ToolStatus {
  error_code?: string | null
  readiness?: {
    installation: 'not_installed' | 'installed' | 'configuration_invalid'
    error_code?: string | null
    readable: boolean
    endpoint?: string
    endpoint_error?: string | null
    runtime: string
    java_executable?: string | null
    java_version?: string | null
    runtime_error?: string | null
    connectivity: string
    daemon_running?: boolean
    managed_daemon?: boolean
    assessment: string
  }
  name: string
  executable: string
  available: boolean
  version: string | null
  error: string | null
  platform_notes: string | null
}

export interface HealthResponse {
  status: string
  version: string
  database: string
}

export interface PaginatedResponse<T> {
  items: T[]
  total: number
  skip: number
  limit: number
}

export interface AuthSessionInfo {
  session_id: string
  issued_at: string
  expires_at: string
}

export interface AuthStatus {
  setup_required: boolean
  authenticated: boolean
  username: string | null
  session: AuthSessionInfo | null
}
