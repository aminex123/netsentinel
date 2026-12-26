import type {
  DetectionEvent,
  Device,
  Incident,
  IncidentState,
  PagedResponse,
  RuleInfo,
  StatsResponse,
  StatusResponse,
  TopologyGraph,
} from '../types/api'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  if (!res.ok) {
    let message = `HTTP ${res.status}`
    try {
      const data = await res.json()
      if (data?.error?.message) message = data.error.message
    } catch {
      // keep default message
    }
    throw new Error(message)
  }
  return res.json() as Promise<T>
}

export const api = {
  getStatus: () => request<StatusResponse>('/api/v1/status'),
  getStats: () => request<StatsResponse>('/api/v1/stats'),
  getRules: () => request<{ items: RuleInfo[] }>('/api/v1/rules'),
  getTopology: () => request<TopologyGraph>('/api/v1/topology'),
  listDevices: (search = '', limit = 100) =>
    request<PagedResponse<Device>>(`/api/v1/devices?search=${encodeURIComponent(search)}&limit=${limit}`),
  getDevice: (id: number) => request<Device>(`/api/v1/devices/${id}`),
  listEvents: (params: { severity?: string; rule?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams()
    if (params.severity) qs.set('severity', params.severity)
    if (params.rule) qs.set('rule', params.rule)
    qs.set('limit', String(params.limit ?? 100))
    return request<PagedResponse<DetectionEvent>>(`/api/v1/events?${qs.toString()}`)
  },
  listIncidents: (params: { state?: string; severity?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams()
    if (params.state) qs.set('state', params.state)
    if (params.severity) qs.set('severity', params.severity)
    qs.set('limit', String(params.limit ?? 100))
    return request<PagedResponse<Incident>>(`/api/v1/incidents?${qs.toString()}`)
  },
  getIncident: (id: number) =>
    request<{ incident: Incident; events: DetectionEvent[] }>(`/api/v1/incidents/${id}`),
  updateIncidentState: (id: number, state: IncidentState, note = '') =>
    request<Incident>(`/api/v1/incidents/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ state, note }),
    }),
}
