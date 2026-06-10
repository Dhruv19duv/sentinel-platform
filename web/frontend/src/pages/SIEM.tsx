import { useState } from 'react'
import { BarChart3, Search, Filter, Download, Clock } from 'lucide-react'

const logSources = [
  { name: 'Syslog', count: 4523812, lastEvent: '12:34:22', status: 'streaming' },
  { name: 'Windows Events', count: 2891234, lastEvent: '12:34:20', status: 'streaming' },
  { name: 'CloudTrail', count: 1234567, lastEvent: '12:34:18', status: 'streaming' },
  { name: 'AuditD', count: 891234, lastEvent: '12:34:15', status: 'streaming' },
  { name: 'Firewall', count: 567890, lastEvent: '12:34:10', status: 'streaming' },
]

export default function SIEM() {
  const [searchQuery, setSearchQuery] = useState('')
  const [eventsPerSecond] = useState(15234)
  const [totalEvents] = useState(10234567890)

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">SIEM & Log Intelligence</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">AI-powered log processing • 10M+ EPS</p>
        </div>
        <div className="flex items-center gap-3">
          <button className="cyber-btn-primary flex items-center gap-2">
            <Search className="w-4 h-4" />
            <span>New Query</span>
          </button>
        </div>
      </div>

      {/* SIEM Stats */}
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
          <p className="cyber-stat text-yellow-400">847</p>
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
              placeholder='Search logs using ES|QL: SELECT * FROM siem-events WHERE source_type = "syslog" AND threat_score > 0.5'
              className="w-full pl-10 pr-4 py-2.5 bg-cyber-dark border border-cyber-border rounded-lg text-sm font-mono text-cyber-text placeholder-cyber-muted/50 focus:outline-none focus:border-cyber-green/50"
            />
          </div>
          <button className="cyber-btn-primary">Search</button>
        </div>
      </div>

      {/* Log Sources */}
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

        {/* Event Timeline */}
        <div className="cyber-card">
          <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
            <Clock className="w-4 h-4 text-cyber-green" />
            Recent Events
          </h3>
          <div className="space-y-2">
            {[
              { time: '12:34:22.123', type: 'Authentication', source: '10.0.0.50', user: 'admin', action: 'Successful login', score: 0.1 },
              { time: '12:34:22.456', type: 'Firewall', source: '45.33.32.156', user: '-', action: 'Blocked inbound TCP/4444', score: 0.7 },
              { time: '12:34:22.789', type: 'Process', source: '10.0.0.15', user: 'SYSTEM', action: 'Process created: powershell.exe', score: 0.5 },
              { time: '12:34:23.012', type: 'DNS', source: '10.0.0.22', user: '-', action: 'Query: evil-c2.xyz [NXDOMAIN]', score: 0.8 },
              { time: '12:34:23.345', type: 'File', source: '10.0.0.100', user: 'jdoe', action: 'File modified: /etc/shadow', score: 0.9 },
            ].map((evt, i) => (
              <div key={i} className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-cyber-dark/50 transition-colors">
                <div className={`w-1.5 h-1.5 rounded-full ${
                  evt.score > 0.7 ? 'bg-red-500' :
                  evt.score > 0.4 ? 'bg-yellow-500' : 'bg-cyber-green'
                }`} />
                <span className="text-[10px] font-mono text-cyber-muted w-24">{evt.time}</span>
                <span className="text-xs font-mono text-cyber-text w-20">{evt.type}</span>
                <span className="text-xs font-mono text-cyber-muted w-28 truncate">{evt.source}</span>
                <span className="text-xs text-cyber-text flex-1 truncate">{evt.action}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
