export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type IncidentState = 'open' | 'acknowledged' | 'resolved' | 'dismissed'

export interface MetricsSnapshot {
  uptime_seconds: number
  packets_captured: number
  packets_parsed: number
  parser_errors: number
  queue_drops: number
  persist_queue_drops: number
  persist_errors: number
  kernel_drops: number
  kernel_if_drops: number
  events_emitted: number
  incidents_updated: number
  queue_depth: number
  persist_queue_depth: number
  processing_lag_ms: number
  last_observation_utc?: string
}

export interface StatusResponse {
  mode: string
  capture_running: boolean
  interface: string
  sensor_id: string
  sensor_name: string
  promiscuous: boolean
  snaplen: number
  metrics: MetricsSnapshot
  warnings: string[]
  db_path: string
  db_size_bytes: number
  privacy: {
    collect_dns_names: boolean
    collect_hostnames: boolean
    redact_dns_in_export: boolean
  }
}

export interface Binding {
  id: number
  device_id: number
  ip: string
  first_seen: string
  last_seen: string
  source: string
  confidence: number
}

export interface Device {
  id: number
  scope_key: string
  mac: string
  vendor: string
  local_mac: boolean
  first_seen: string
  last_seen: string
  hostname?: string
  evidence_source: string
  confidence: number
  observation_count: number
  tags: string[]
  ips?: string[]
  bindings?: Binding[]
}

export interface EvidenceSample {
  timestamp: string
  summary: string
  src_mac?: string
  dst_mac?: string
  src_ip?: string
  dst_ip?: string
  protocol?: string
  detail?: string
}

export interface DetectionEvent {
  id: number
  rule_id: string
  scope_key: string
  subject: string
  severity: Severity
  confidence: number
  first_seen: string
  last_seen: string
  count: number
  evidence: EvidenceSample[]
  explanation: string
  recommended_investigation: string
  dedup_key: string
}

export interface Incident {
  id: number
  correlation_key: string
  title: string
  severity: Severity
  state: IncidentState
  first_seen: string
  last_seen: string
  count: number
  summary?: string
  event_ids?: number[]
}

export interface RuleInfo {
  id: string
  enabled: boolean
  severity: Severity
  threshold?: number
  window_seconds?: number
  description: string
  limitations: string
}

export interface StatsResponse {
  device_count: number
  event_count: number
  incidents_by_severity: Record<string, number>
  open_incidents: number
  events_by_rule: Record<string, number>
  db_size_bytes: number
}

export interface TopologyNode {
  id: string
  label: string
  kind: string
  mac?: string
  ips?: string[]
  vendor?: string
  local_mac?: boolean
  scope_key?: string
}

export interface TopologyEdge {
  source: string
  target: string
  kind: string
  evidence: string
  count: number
}

export interface TopologyGraph {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  notes: string[]
}

export interface PagedResponse<T> {
  items: T[]
  next_cursor: number
}
