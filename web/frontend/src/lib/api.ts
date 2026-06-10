/**
 * SENTINEL Dashboard — API Client
 * Real-time data fetching from the backend API gateway.
 * Falls back to demo data when backend is unavailable.
 */

const API_BASE = '/api/v1';

interface FetchOptions {
  method?: string
  body?: any
  headers?: Record<string, string>
}

async function fetchAPI<T>(endpoint: string, options: FetchOptions = {}): Promise<T> {
  const url = `${API_BASE}${endpoint}`
  const config: RequestInit = {
    method: options.method || 'GET',
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
    ...(options.body ? { body: JSON.stringify(options.body) } : {}),
  }

  try {
    const response = await fetch(url, config)
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`)
    }
    return await response.json()
  } catch (error) {
    console.warn(`[API] ${endpoint} failed, using demo data:`, error)
    throw error
  }
}

// === Dashboard ===

export interface DashboardMetrics {
  total_alerts: number
  critical_alerts: number
  high_alerts: number
  medium_alerts: number
  low_alerts: number
  packets_processed: number
  threats_blocked: number
  active_incidents: number
  compliance_score: number
}

export async function getDashboardMetrics(): Promise<DashboardMetrics> {
  return fetchAPI<DashboardMetrics>('/dashboard/metrics')
}

// === Alerts ===

export interface Alert {
  id: string
  alert_type: string
  severity: string
  source_ip: string
  destination_ip: string
  protocol: string
  description: string
  mitre_technique: string | null
  timestamp: string
  status: string
}

export async function getAlerts(params?: {
  skip?: number
  limit?: number
  severity?: string
}): Promise<Alert[]> {
  const query = new URLSearchParams()
  if (params?.skip) query.set('skip', String(params.skip))
  if (params?.limit) query.set('limit', String(params.limit))
  if (params?.severity) query.set('severity', params.severity)
  const qs = query.toString()
  return fetchAPI<Alert[]>(`/dashboard/alerts${qs ? `?${qs}` : ''}`)
}

export async function getAlert(id: string): Promise<Alert> {
  return fetchAPI<Alert>(`/dashboard/alerts/${id}`)
}

// === Network Flows ===

export interface NetworkFlow {
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: string
  bytes_sent: number
  threat_score: number
  timestamp: string
}

export async function getNetworkFlows(limit = 100): Promise<NetworkFlow[]> {
  return fetchAPI<NetworkFlow[]>(`/dashboard/network-flows?limit=${limit}`)
}

// === Compliance ===

export interface ComplianceStatus {
  iso_27001: { score: number; status: string; controls_passed: number; controls_total: number }
  soc2: { score: number; status: string; controls_passed: number; controls_total: number }
  pci_dss: { score: number; status: string; controls_passed: number; controls_total: number }
  gdpr: { score: number; status: string; articles_passed: number; articles_total: number }
  it_act_2000: { score: number; status: string; sections_passed: number; sections_total: number }
  overall_score: number
}

export async function getComplianceStatus(): Promise<ComplianceStatus> {
  return fetchAPI<ComplianceStatus>('/dashboard/compliance')
}

// === Network Status ===

export interface NetworkStatus {
  status: string
  interface: string
  packets_captured: number
  bytes_processed: string
  uptime_seconds: number
  threats_detected: number
  sniffer_version: string
}

export async function getNetworkStatus(): Promise<NetworkStatus> {
  return fetchAPI<NetworkStatus>('/network/status')
}

// === Network Stats ===

export interface NetworkStats {
  packets_per_second: number
  bytes_per_second: number
  active_flows: number
  unique_sources: number
  unique_destinations: number
  protocols: Record<string, number>
  top_ports: number[]
  threat_level: string
}

export async function getNetworkStats(): Promise<NetworkStats> {
  return fetchAPI<NetworkStats>('/network/stats')
}

// === SIEM ===

export async function ingestLogs(logs: any[]): Promise<{ status: string; events_ingested: number }> {
  return fetchAPI('/siem/ingest', {
    method: 'POST',
    body: logs,
  })
}

export async function searchLogs(query: string): Promise<{ total_hits: number; took_ms: number; results: any[] }> {
  return fetchAPI(`/siem/search?query=${encodeURIComponent(query)}`)
}

// === Vulnerability Scanner ===

export async function startScan(targets: string[]): Promise<{
  scan_id: string
  status: string
  targets: string[]
  estimated_duration_seconds: number
}> {
  return fetchAPI('/vuln/scan', {
    method: 'POST',
    body: targets,
  })
}

export async function getScanResults(scanId: string): Promise<any> {
  return fetchAPI(`/vuln/scan/${scanId}`)
}

// === Threat Intelligence ===

export async function getIOCs(params?: {
  feed?: string
  limit?: number
}): Promise<{ total: number; iocs: any[] }> {
  const query = new URLSearchParams()
  if (params?.feed) query.set('feed', params.feed)
  if (params?.limit) query.set('limit', String(params.limit))
  const qs = query.toString()
  return fetchAPI(`/threat/iocs${qs ? `?${qs}` : ''}`)
}

// === SOAR ===

export interface Incident {
  id: string
  title: string
  severity: string
  status: string
  assigned_to: string
  playbook: string
  created_at: string
}

export async function getIncidents(): Promise<Incident[]> {
  return fetchAPI<Incident[]>('/soar/incidents')
}

// === Forensics ===

export async function createCase(title: string, description: string, severity = 'high'): Promise<any> {
  return fetchAPI('/forensics/cases', {
    method: 'POST',
    body: { title, description, severity },
  })
}

// === Health Check ===

export async function healthCheck(): Promise<{ status: string; modules: Record<string, string> }> {
  return fetchAPI('/health')
}
