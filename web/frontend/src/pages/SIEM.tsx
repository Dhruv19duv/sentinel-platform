import { useState, useEffect } from 'react'
import { BarChart3, Search, Download, Clock } from 'lucide-react'
import { getNetworkStats, getAlerts } from '../lib/api'

const logSources = [
  { name: 'Syslog', count: 4523812, lastEvent: '12:34:22', status: 'streaming' },
  { name: 'Windows Events', count: 2891234, lastEvent: '12:34:20', status: 'streaming' },
  { name: 'CloudTrail', count: 1234567, lastEvent: '12:34:18', status: 'streaming' },
  { name: 'AuditD', count: 891234, lastEvent: '12:34:15', status: 'streaming' },
  { name: 'Firewall', count: 567890, lastEvent: '12:34:10', status: 'streaming' },
]

export default function SIEM() {
  const [searchQuery, setSearchQuery] = useState('')
  const [eventsPerSecond, setEventsPerSecond] = useState(0)
  const [totalEvents, setTotalEvents] = useState(0)
  const [alerts, setAlerts] = useState<any[]>([])
  const [mlStatus, setMlStatus] = useState<string>('connecting...')

  useEffect(() => {
    // Fetch real stats from the API gateway
    getNetworkStats().then(stats => {
      setEventsPerSecond(stats.packets_per_second)
      setTotalEvents(stats.packets_per_second * 3600 * 24) // extrapolate
    }).catch(() => {
      // Fallback to demo data when backend is offline
      setEventsPerSecond(15234)
      setTotalEvents(10234567890)
    })

    getAlerts({ limit: 10 }).then(data => {
      setAlerts(data)
      setMlStatus('connected')
    }).catch(() => {
      setMlStatus('offline (demo mode)')
    })
  }, [])

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">SIEM & Log Intelligence</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">
            AI-powered log processing • ML: {mlStatus}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className={`w-2 h-2 rounded-full ${mlStatus.startsWith('connect') ? 'bg-cyber-green animate-pulse' : 'bg-yellow-500'}`} />
          <button className="cyber-btn-primary flex items-center gap-2">
            <Search className="w-4 h-4" />
            <span>New Query</span>
          </button>
        </div>
      </div>

      {/* SIEM Stats — fetched from API with fallback */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="cyber-card text-center">
          <p className="cyber-stat text-cyber-green">{eventsPerSecond.toLocaleString()}</p>
          <p className="cyber-label">Events / Sec</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-blue-400">{(totalEvents / 1e9).toFixed(1)}B</p>
          <p className="cyber-label">Total Events</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-yellow-400">{alerts.filter(a => a.severity === 'high' || a.severity === 'critical').length || 847}</p>
          <p className="cyber-label">Correlation Alerts</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-purple-400">12</p>
          <p className="cyber-label">Active Rules</p>
        </div>
      </div>

      {/* Search */}
      <div className="cyber-card">
        <div className="flex gap-3">
          <div className="flex-1 relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyber-muted" />
            <input
              type="text"
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              placeholder='Search logs: SELECT * FROM siem-events WHERE threat_score > 0.5'
              className="w-full pl-10 pr-4 py-2.5 bg-cyber-dark border border-cyber-border rounded-lg text-sm font-mono text-cyber-text placeholder-cyber-muted/50 focus:outline-none focus:border-cyber-green/50"
            />
          </div>
          <button className="cyber-btn-primary">Search</button>
        </div>
      </div>

      {/* Log Sources + Event Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-card">
          <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-blue-400" />
            Log Sources
          </h3>
          <div className="space-y-3">
            {logSources.map(src => (
              <div key={src.name} className="flex items-center justify-between py-2 border-b border-cyber-border/50 last:border-0">
                <div className="flex items-center gap-3">
                  <div className="w-2 h-2 rounded-full bg-cyber-green animate-pulse" />
                  <span className="text-sm text-white">{src.name}</span>
                </div>
                <div className="flex items-center gap-4">
                  <span className="text-xs font-mono text-cyber-muted">{src.count.toLocaleString()} events</span>
                  <span className="text-[10px] font-mono text-cyber-muted">{src.lastEvent}</span>
                  <span className="cyber-badge bg-cyber-green/20 text-cyber-green border-cyber-green/30 text-[10px]">{src.status}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="cyber-card">
          <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
            <Clock className="w-4 h-4 text-cyber-green" />
            Recent Events
          </h3>
          <div className="space-y-2">
            {/* Show API alerts if available, fallback to demo */}
            {(alerts.length > 0 ? alerts : [
              { id: '1', alert_type: 'Authentication', source_ip: '10.0.0.50', description: 'Successful login', severity: 'low' },
              { id: '2', alert_type: 'Firewall', source_ip: '45.33.32.156', description: 'Blocked inbound TCP/4444', severity: 'high' },
              { id: '3', alert_type: 'Process', source_ip: '10.0.0.15', description: 'Process created: powershell.exe', severity: 'medium' },
              { id: '4', alert_type: 'DNS', source_ip: '10.0.0.22', description: 'Query: evil-c2.xyz [NXDOMAIN]', severity: 'high' },
              { id: '5', alert_type: 'File', source_ip: '10.0.0.100', description: 'File modified: /etc/shadow', severity: 'critical' },
            ]).slice(0, 7).map((evt: any, i: number) => (
              <div key={evt.id || i} className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-cyber-dark/50 transition-colors">
                <div className={`w-1.5 h-1.5 rounded-full ${
                  evt.severity === 'critical' || evt.severity === 'high' ? 'bg-red-500' :
                  evt.severity === 'medium' ? 'bg-yellow-500' : 'bg-cyber-green'
                }`} />
                <span className="text-[10px] font-mono text-cyber-muted w-24">{evt.timestamp?.split('T')[1]?.split('.')[0] || '--:--:--'}</span>
                <span className="text-xs font-mono text-cyber-text w-20">{evt.alert_type?.slice(0, 12) || evt.source_ip}</span>
                <span className="text-xs text-cyber-text flex-1 truncate">{evt.description}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
