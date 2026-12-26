import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BookOpen,
  Download,
  Monitor,
  Network,
  Pause,
  Play,
  RefreshCw,
  Server,
  Shield,
} from 'lucide-react'
import { api } from './api/client'
import { EmptyState, ErrorBanner, formatBytes, formatTime, MetricCard, SeverityBadge, StateBadge } from './components/ui'
import { useEventStream } from './hooks/useEventStream'
import type {
  DetectionEvent,
  Device,
  Incident,
  IncidentState,
  RuleInfo,
  StatsResponse,
  StatusResponse,
  TopologyGraph,
} from './types/api'

type Tab = 'overview' | 'devices' | 'incidents' | 'events' | 'topology' | 'rules' | 'system'

const NAV_ITEMS: { id: Tab; label: string; icon: typeof Activity }[] = [
  { id: 'overview', label: 'Overview', icon: Shield },
  { id: 'devices', label: 'Devices', icon: Monitor },
  { id: 'incidents', label: 'Incidents', icon: AlertTriangle },
  { id: 'events', label: 'Live Events', icon: Activity },
  { id: 'topology', label: 'Topology', icon: Network },
  { id: 'rules', label: 'Rules', icon: BookOpen },
  { id: 'system', label: 'System', icon: Server },
]

export function App() {
  const [tab, setTab] = useState<Tab>('overview')
  const [status, setStatus] = useState<StatusResponse | null>(null)
  const [stats, setStats] = useState<StatsResponse | null>(null)
  const [devices, setDevices] = useState<Device[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [events, setEvents] = useState<DetectionEvent[]>([])
  const [rules, setRules] = useState<RuleInfo[]>([])
  const [topology, setTopology] = useState<TopologyGraph | null>(null)

  const [selectedDevice, setSelectedDevice] = useState<Device | null>(null)
  const [selectedIncident, setSelectedIncident] = useState<{ incident: Incident; events: DetectionEvent[] } | null>(null)

  const [deviceSearch, setDeviceSearch] = useState('')
  const [incidentStateFilter, setIncidentStateFilter] = useState('')
  const [eventRuleFilter, setEventRuleFilter] = useState('')
  const [eventSeverityFilter, setEventSeverityFilter] = useState('')
  const [paused, setPaused] = useState(false)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadSnapshot = useCallback(async () => {
    try {
      setError(null)
      const [st, statsRes, devsRes, incRes, evRes, rulesRes, topoRes] = await Promise.all([
        api.getStatus(),
        api.getStats(),
        api.listDevices(deviceSearch, 100),
        api.listIncidents({ state: incidentStateFilter, limit: 100 }),
        api.listEvents({ rule: eventRuleFilter, severity: eventSeverityFilter, limit: 100 }),
        api.getRules(),
        api.getTopology(),
      ])
      setStatus(st)
      setStats(statsRes)
      setDevices(devsRes.items)
      setIncidents(incRes.items)
      if (!paused) setEvents(evRes.items)
      setRules(rulesRes.items)
      setTopology(topoRes)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to reach NetSentinel API')
    } finally {
      setLoading(false)
    }
  }, [deviceSearch, incidentStateFilter, eventRuleFilter, eventSeverityFilter, paused])

  useEffect(() => {
    void loadSnapshot()
  }, [loadSnapshot])

  const streamStatus = useEventStream(() => {
    if (!paused) void loadSnapshot()
  })

  const openDeviceDetail = async (id: number) => {
    try {
      const detail = await api.getDevice(id)
      setSelectedDevice(detail)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load device details')
    }
  }

  const openIncidentDetail = async (id: number) => {
    try {
      const detail = await api.getIncident(id)
      setSelectedIncident(detail)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load incident details')
    }
  }

  const updateIncident = async (id: number, nextState: IncidentState) => {
    try {
      await api.updateIncidentState(id, nextState, `Updated from UI to ${nextState}`)
      await loadSnapshot()
      if (selectedIncident?.incident.id === id) {
        const refreshed = await api.getIncident(id)
        setSelectedIncident(refreshed)
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to update incident state')
    }
  }

  const uniqueRules = useMemo(() => {
    const s = new Set<string>()
    for (const r of rules) s.add(r.id)
    for (const ev of events) s.add(ev.rule_id)
    return Array.from(s).sort()
  }, [rules, events])

  const totalDrops =
    (status?.metrics.queue_drops ?? 0) +
    (status?.metrics.persist_queue_drops ?? 0) +
    (status?.metrics.kernel_drops ?? 0)

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="flex min-h-screen flex-col md:flex-row">
        {/* Sidebar */}
        <aside className="w-full border-b border-slate-800 bg-slate-950/95 md:w-60 md:shrink-0 md:border-b-0 md:border-r">
          <div className="flex items-center gap-2.5 border-b border-slate-800 px-4 py-4">
            <Shield className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <div>
              <div className="text-sm font-semibold tracking-tight text-slate-100">NetSentinel</div>
              <div className="text-[11px] text-slate-400">Passive LAN Monitor</div>
            </div>
          </div>

          <nav aria-label="Primary navigation" className="flex gap-1 overflow-x-auto p-2 md:flex-col">
            {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
              const active = tab === id
              return (
                <button
                  key={id}
                  onClick={() => setTab(id)}
                  className={`flex shrink-0 items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm transition-colors ${
                    active
                      ? 'bg-emerald-500/15 font-medium text-emerald-300'
                      : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{label}</span>
                  {id === 'incidents' && (stats?.open_incidents ?? 0) > 0 && (
                    <span className="ml-auto rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                      {stats?.open_incidents}
                    </span>
                  )}
                </button>
              )
            })}
          </nav>

          <div className="hidden border-t border-slate-800 p-4 text-xs text-slate-400 md:block">
            <div className="flex items-center gap-2">
              <span
                className={`h-2 w-2 rounded-full ${
                  streamStatus === 'connected'
                    ? 'bg-emerald-400'
                    : streamStatus === 'connecting'
                      ? 'bg-amber-400'
                      : 'bg-red-400'
                }`}
              />
              <span className="capitalize">Stream: {streamStatus}</span>
            </div>
            <div className="mt-2">
              Mode:{' '}
              <span className="font-mono text-slate-200">{status?.mode ?? '—'}</span>
            </div>
            <div className="mt-1">
              Capture:{' '}
              <span className={status?.capture_running ? 'text-emerald-300' : 'text-amber-300'}>
                {status?.capture_running ? 'Running' : 'Stopped'}
              </span>
            </div>
          </div>
        </aside>

        {/* Main */}
        <main className="min-w-0 flex-1 p-4 md:p-6">
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-xl font-semibold text-slate-100">
                {NAV_ITEMS.find((n) => n.id === tab)?.label}
              </h1>
              <p className="text-xs text-slate-400">
                Evidence-based passive telemetry — anomalies require operator verification.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setPaused((p) => !p)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
                {paused ? 'Resume UI' : 'Pause UI'}
              </button>
              <button
                onClick={() => void loadSnapshot()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </button>
            </div>
          </div>

          {status?.warnings && status.warnings.length > 0 && (
            <div className="mb-4 space-y-2">
              {status.warnings.map((w, i) => (
                <div
                  key={i}
                  className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200"
                >
                  {w}
                </div>
              ))}
            </div>
          )}

          {error && (
            <div className="mb-4">
              <ErrorBanner message={error} onRetry={() => void loadSnapshot()} />
            </div>
          )}

          {loading ? (
            <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
              Loading telemetry…
            </div>
          ) : (
            <>
              {tab === 'overview' && (
                <div className="space-y-6">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <MetricCard
                      label="Observed Devices"
                      value={stats?.device_count ?? 0}
                      sub="Scoped by sensor / interface / VLAN"
                    />
                    <MetricCard
                      label="Open Incidents"
                      value={stats?.open_incidents ?? 0}
                      sub={`${Object.values(stats?.incidents_by_severity ?? {}).reduce((a, b) => a + b, 0)} total correlated`}
                    />
                    <MetricCard
                      label="Packets Parsed"
                      value={status?.metrics.packets_parsed ?? 0}
                      sub={`${status?.metrics.parser_errors ?? 0} parser errors`}
                    />
                    <MetricCard
                      label="Packet Drops"
                      value={totalDrops}
                      sub={`Queue ${status?.metrics.queue_drops ?? 0} · Kernel ${status?.metrics.kernel_drops ?? 0}`}
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
                      <h2 className="text-sm font-medium text-slate-200">Incidents by Severity</h2>
                      <div className="mt-3 space-y-2">
                        {(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => {
                          const cnt = stats?.incidents_by_severity?.[sev] ?? 0
                          return (
                            <div key={sev} className="flex items-center justify-between text-xs">
                              <SeverityBadge severity={sev} />
                              <span className="font-mono text-slate-200">{cnt}</span>
                            </div>
                          )
                        })}
                      </div>
                    </section>

                    <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
                      <h2 className="text-sm font-medium text-slate-200">Top Triggered Rules</h2>
                      {Object.keys(stats?.events_by_rule ?? {}).length === 0 ? (
                        <p className="mt-3 text-xs text-slate-400">No events recorded yet.</p>
                      ) : (
                        <div className="mt-3 space-y-2">
                          {Object.entries(stats?.events_by_rule ?? {})
                            .sort((a, b) => b[1] - a[1])
                            .slice(0, 8)
                            .map(([rule, count]) => (
                              <div key={rule} className="flex items-center justify-between text-xs">
                                <span className="font-mono text-slate-300">{rule}</span>
                                <span className="font-mono text-slate-100">{count}</span>
                              </div>
                            ))}
                        </div>
                      )}
                    </section>
                  </div>
                </div>
              )}

              {tab === 'devices' && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="search"
                      value={deviceSearch}
                      onChange={(e) => setDeviceSearch(e.target.value)}
                      placeholder="Filter by IP, MAC, vendor, hostname…"
                      className="w-full max-w-sm rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  {devices.length === 0 ? (
                    <EmptyState title="No observed devices" description="No scoped MAC addresses match the current filter." />
                  ) : (
                    <div className="overflow-x-auto rounded-lg border border-slate-800">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                          <tr>
                            <th className="px-3 py-2.5 font-medium">MAC</th>
                            <th className="px-3 py-2.5 font-medium">IPs</th>
                            <th className="px-3 py-2.5 font-medium">Vendor</th>
                            <th className="px-3 py-2.5 font-medium">Scope</th>
                            <th className="px-3 py-2.5 font-medium">Count</th>
                            <th className="px-3 py-2.5 font-medium">Last Seen</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/80 bg-slate-950">
                          {devices.map((d) => (
                            <tr
                              key={d.id}
                              onClick={() => void openDeviceDetail(d.id)}
                              className="cursor-pointer hover:bg-slate-900/70"
                            >
                              <td className="px-3 py-2.5 font-mono text-slate-100">
                                {d.mac}
                                {d.local_mac && (
                                  <span className="ml-2 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                                    local
                                  </span>
                                )}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-slate-300">
                                {(d.ips ?? []).join(', ') || '—'}
                              </td>
                              <td className="px-3 py-2.5 text-slate-300">{d.vendor || 'Unknown'}</td>
                              <td className="px-3 py-2.5 font-mono text-slate-400">{d.scope_key}</td>
                              <td className="px-3 py-2.5 font-mono text-slate-300">{d.observation_count}</td>
                              <td className="px-3 py-2.5 text-slate-400">{formatTime(d.last_seen)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {selectedDevice && (
                    <div className="rounded-lg border border-slate-700 bg-slate-900/90 p-4">
                      <div className="flex items-center justify-between">
                        <h3 className="font-mono text-sm font-semibold text-slate-100">
                          {selectedDevice.mac}
                        </h3>
                        <button
                          onClick={() => setSelectedDevice(null)}
                          className="text-xs text-slate-400 hover:text-slate-200"
                        >
                          Close
                        </button>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">
                        Scope: <span className="font-mono">{selectedDevice.scope_key}</span> · Vendor:{' '}
                        {selectedDevice.vendor || 'Unknown'} · First seen: {formatTime(selectedDevice.first_seen)}
                      </p>
                      <div className="mt-3">
                        <div className="text-xs font-medium text-slate-300">IP Binding History</div>
                        {(selectedDevice.bindings ?? []).length === 0 ? (
                          <p className="mt-1 text-xs text-slate-500">No IP bindings recorded.</p>
                        ) : (
                          <ul className="mt-1 space-y-1 text-xs font-mono text-slate-300">
                            {selectedDevice.bindings?.map((b) => (
                              <li key={b.id}>
                                {b.ip} ({b.source}, conf {b.confidence.toFixed(1)}) — {formatTime(b.first_seen)} → {formatTime(b.last_seen)}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {tab === 'incidents' && (
                <div className="space-y-4">
                  <div className="flex flex-wrap gap-2">
                    <select
                      aria-label="Filter incidents by state"
                      value={incidentStateFilter}
                      onChange={(e) => setIncidentStateFilter(e.target.value)}
                      className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
                    >
                      <option value="">All states</option>
                      <option value="open">Open</option>
                      <option value="acknowledged">Acknowledged</option>
                      <option value="resolved">Resolved</option>
                      <option value="dismissed">Dismissed</option>
                    </select>
                  </div>

                  {incidents.length === 0 ? (
                    <EmptyState title="No incidents" description="No correlated incidents match the selected state." />
                  ) : (
                    <div className="space-y-2">
                      {incidents.map((inc) => (
                        <div
                          key={inc.id}
                          className="rounded-lg border border-slate-800 bg-slate-900/60 p-4"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <SeverityBadge severity={inc.severity} />
                            <StateBadge state={inc.state} />
                            <button
                              onClick={() => void openIncidentDetail(inc.id)}
                              className="text-left text-sm font-medium text-slate-100 hover:text-emerald-300"
                            >
                              {inc.title}
                            </button>
                            <span className="ml-auto font-mono text-xs text-slate-400">
                              ×{inc.count} · {formatTime(inc.last_seen)}
                            </span>
                          </div>
                          {inc.summary && <p className="mt-2 text-xs text-slate-400">{inc.summary}</p>}
                          <div className="mt-3 flex flex-wrap gap-2">
                            {(['acknowledged', 'resolved', 'dismissed', 'open'] as IncidentState[])
                              .filter((s) => s !== inc.state)
                              .map((s) => (
                                <button
                                  key={s}
                                  onClick={() => void updateIncident(inc.id, s)}
                                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs capitalize text-slate-200 hover:border-slate-500"
                                >
                                  Mark {s}
                                </button>
                              ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {selectedIncident && (
                    <div className="rounded-lg border border-slate-700 bg-slate-900/90 p-4">
                      <div className="flex items-center justify-between">
                        <h3 className="text-sm font-semibold text-slate-100">
                          Incident #{selectedIncident.incident.id}: {selectedIncident.incident.title}
                        </h3>
                        <button
                          onClick={() => setSelectedIncident(null)}
                          className="text-xs text-slate-400 hover:text-slate-200"
                        >
                          Close
                        </button>
                      </div>
                      <div className="mt-3 space-y-2">
                        {selectedIncident.events.map((ev) => (
                          <div key={ev.id} className="rounded border border-slate-800 bg-slate-950 p-3 text-xs">
                            <div className="flex items-center gap-2">
                              <SeverityBadge severity={ev.severity} />
                              <span className="font-mono text-slate-200">{ev.rule_id}</span>
                              <span className="text-slate-400">{ev.subject}</span>
                              <span className="ml-auto font-mono text-slate-500">count {ev.count}</span>
                            </div>
                            <p className="mt-1.5 text-slate-300">{ev.explanation}</p>
                            <p className="mt-1 text-slate-500">Investigation: {ev.recommended_investigation}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {tab === 'events' && (
                <div className="space-y-4">
                  <div className="flex flex-wrap gap-2">
                    <select
                      aria-label="Filter events by rule"
                      value={eventRuleFilter}
                      onChange={(e) => setEventRuleFilter(e.target.value)}
                      className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
                    >
                      <option value="">All rules</option>
                      {uniqueRules.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label="Filter events by severity"
                      value={eventSeverityFilter}
                      onChange={(e) => setEventSeverityFilter(e.target.value)}
                      className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
                    >
                      <option value="">All severities</option>
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                      <option value="info">Info</option>
                    </select>
                  </div>

                  {events.length === 0 ? (
                    <EmptyState title="No events" description="No detection events match your current filters." />
                  ) : (
                    <div className="overflow-x-auto rounded-lg border border-slate-800">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                          <tr>
                            <th className="px-3 py-2.5 font-medium">Severity</th>
                            <th className="px-3 py-2.5 font-medium">Rule</th>
                            <th className="px-3 py-2.5 font-medium">Subject</th>
                            <th className="px-3 py-2.5 font-medium">Explanation</th>
                            <th className="px-3 py-2.5 font-medium">Count</th>
                            <th className="px-3 py-2.5 font-medium">Last Seen</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/80 bg-slate-950">
                          {events.map((ev) => (
                            <tr key={ev.id} className="align-top">
                              <td className="px-3 py-2.5"><SeverityBadge severity={ev.severity} /></td>
                              <td className="px-3 py-2.5 font-mono text-slate-200">{ev.rule_id}</td>
                              <td className="px-3 py-2.5 font-mono text-slate-300">{ev.subject}</td>
                              <td className="px-3 py-2.5 text-slate-400">{ev.explanation}</td>
                              <td className="px-3 py-2.5 font-mono text-slate-300">{ev.count}</td>
                              <td className="px-3 py-2.5 whitespace-nowrap text-slate-400">{formatTime(ev.last_seen)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {tab === 'topology' && (
                <div className="space-y-4">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-xs text-slate-300">
                    {(topology?.notes ?? []).map((n, i) => (
                      <p key={i} className={i > 0 ? 'mt-1 text-slate-400' : ''}>{n}</p>
                    ))}
                  </div>

                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                      <h2 className="text-sm font-medium text-slate-200">
                        Observed Nodes ({topology?.nodes.length ?? 0})
                      </h2>
                      <div className="mt-3 space-y-2">
                        {(topology?.nodes ?? []).map((n) => (
                          <div key={n.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs">
                            <div>
                              <span className="font-mono text-slate-100">{n.label}</span>
                              <span className="ml-2 font-mono text-slate-500">{n.mac}</span>
                            </div>
                            <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] uppercase text-slate-300">
                              {n.kind}
                            </span>
                          </div>
                        ))}
                      </div>
                    </section>

                    <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                      <h2 className="text-sm font-medium text-slate-200">
                        Evidence-Backed Edges ({topology?.edges.length ?? 0})
                      </h2>
                      {(topology?.edges ?? []).length === 0 ? (
                        <p className="mt-3 text-xs text-slate-400">
                          No unicast peer exchanges recorded. Broadcast-only traffic does not establish peer links.
                        </p>
                      ) : (
                        <div className="mt-3 space-y-2">
                          {topology?.edges.map((e, i) => (
                            <div key={i} className="rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs">
                              <div className="font-mono text-slate-200">
                                {e.source.split('|').pop()} → {e.target.split('|').pop()}
                              </div>
                              <div className="mt-0.5 text-slate-400">
                                {e.kind} · {e.evidence} · ×{e.count}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </section>
                  </div>
                </div>
              )}

              {tab === 'rules' && (
                <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                  {rules.map((r) => (
                    <div key={r.id} className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-medium text-slate-100">{r.id}</span>
                        <SeverityBadge severity={r.severity} />
                        <span
                          className={`ml-auto rounded px-2 py-0.5 text-[10px] font-medium uppercase ${
                            r.enabled ? 'bg-emerald-500/15 text-emerald-300' : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {r.enabled ? 'enabled' : 'disabled'}
                        </span>
                      </div>
                      <p className="mt-2 text-slate-300">{r.description}</p>
                      <p className="mt-1 text-slate-500">Limitations: {r.limitations}</p>
                      {(r.threshold || r.window_seconds) && (
                        <p className="mt-2 font-mono text-slate-400">
                          {r.threshold ? `threshold=${r.threshold} ` : ''}
                          {r.window_seconds ? `window=${r.window_seconds}s` : ''}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {tab === 'system' && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    <MetricCard label="Sensor Mode" value={status?.mode ?? '—'} sub={`Interface: ${status?.interface || 'offline'}`} />
                    <MetricCard label="Database Size" value={formatBytes(status?.db_size_bytes ?? 0)} sub={status?.db_path} />
                    <MetricCard
                      label="Processing Lag"
                      value={`${(status?.metrics.processing_lag_ms ?? 0).toFixed(2)} ms`}
                      sub={`Queue depth ${status?.metrics.queue_depth ?? 0}`}
                    />
                  </div>

                  <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-xs">
                    <h2 className="text-sm font-medium text-slate-200">Privacy & Capture Controls</h2>
                    <dl className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <div>
                        <dt className="text-slate-400">Collect DNS names</dt>
                        <dd className="font-mono text-slate-200">{String(status?.privacy.collect_dns_names ?? false)}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-400">Collect DHCP hostnames</dt>
                        <dd className="font-mono text-slate-200">{String(status?.privacy.collect_hostnames ?? false)}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-400">Promiscuous mode</dt>
                        <dd className="font-mono text-slate-200">{String(status?.promiscuous ?? false)}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-400">Snaplen</dt>
                        <dd className="font-mono text-slate-200">{status?.snaplen ?? 512} bytes</dd>
                      </div>
                    </dl>
                  </section>

                  <section className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
                    <h2 className="text-sm font-medium text-slate-200">Export Metadata</h2>
                    <p className="mt-1 text-xs text-slate-400">
                      Payload-free metadata only. CSV exports neutralize spreadsheet formula injection characters.
                    </p>
                    <div className="mt-3 flex gap-2">
                      <a
                        href="/api/v1/export?format=json"
                        className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Export JSON
                      </a>
                      <a
                        href="/api/v1/export?format=csv"
                        className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Export CSV
                      </a>
                    </div>
                  </section>
                </div>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  )
}
export default App
