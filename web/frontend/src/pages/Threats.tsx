import { useState, useEffect } from 'react'
import { Siren, Filter, Download, Play, RefreshCw } from 'lucide-react'
import { getAlerts, getNetworkStatus } from '../lib/api'

export default function Threats() {
  const [filter, setFilter] = useState('all')
  const [alerts, setAlerts] = useState<any[]>([])
  const [status, setStatus] = useState<'loading' | 'online' | 'offline'>('loading')

  useEffect(() => {
    getAlerts({ limit: 50 }).then(data => {
      setAlerts(data)
      setStatus('online')
    }).catch(() => {
      setStatus('offline')
    })
  }, [])

  // Fallback demo data when backend is offline
  const threatData = alerts.length > 0 ? alerts : [
    { id: 'ALT-001', alert_type: 'Port Scan', severity: 'high', source_ip: '45.33.32.156', destination_ip: '10.0.0.5', protocol: 'TCP', destination_port: 4444, timestamp: '12:34:22', status: 'investigating', mitre_technique: 'T1046', confidence: 0.85 },
    { id: 'ALT-002', alert_type: 'Malware C2', severity: 'critical', source_ip: '10.0.0.15', destination_ip: '185.234.72.18', protocol: 'TCP', destination_port: 8080, timestamp: '12:32:15', status: 'open', mitre_technique: 'T1071', confidence: 0.95 },
    { id: 'ALT-003', alert_type: 'DNS Tunneling', severity: 'high', source_ip: '10.0.0.22', destination_ip: '8.8.8.8', protocol: 'UDP', destination_port: 53, timestamp: '12:28:44', status: 'open', mitre_technique: 'T1572', confidence: 0.78 },
    { id: 'ALT-004', alert_type: 'Brute Force', severity: 'high', source_ip: '103.235.46.91', destination_ip: '10.0.0.50', protocol: 'TCP', destination_port: 22, timestamp: '12:25:01', status: 'open', mitre_technique: 'T1110', confidence: 0.82 },
    { id: 'ALT-005', alert_type: 'Data Exfiltration', severity: 'critical', source_ip: '10.0.0.100', destination_ip: '198.51.100.23', protocol: 'ICMP', destination_port: 0, timestamp: '12:20:33', status: 'escalated', mitre_technique: 'T1048', confidence: 0.92 },
  ]

  const filtered = filter === 'all' ? threatData : threatData.filter(t => t.severity === filter)

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Network Threat Detection</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">
            Real-time packet analysis • <span className={status === 'online' ? 'text-cyber-green' : 'text-yellow-500'}>{status === 'online' ? 'API connected' : 'demo mode'}</span>
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className={`w-2 h-2 rounded-full ${status === 'online' ? 'bg-cyber-green animate-pulse' : 'bg-yellow-500'}`} />
          <button className="cyber-btn-primary flex items-center gap-2">
            <Play className="w-4 h-4" />
            <span>Capture</span>
          </button>
          <button className="cyber-btn flex items-center gap-2 text-cyber-muted border border-cyber-border hover:bg-cyber-card/50">
            <Download className="w-4 h-4" />
            <span>Export</span>
          </button>
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
        <div className="cyber-card text-center"><p className="cyber-stat text-red-400">{threatData.length}</p><p className="cyber-label">Active Threats</p></div>
        <div className="cyber-card text-center"><p className="cyber-stat text-red-500">{threatData.filter(t => t.severity === 'critical').length}</p><p className="cyber-label">Critical</p></div>
        <div className="cyber-card text-center"><p className="cyber-stat text-orange-400">{threatData.filter(t => t.severity === 'high').length}</p><p className="cyber-label">High</p></div>
        <div className="cyber-card text-center"><p className="cyber-stat text-yellow-400">{threatData.filter(t => t.severity === 'medium').length}</p><p className="cyber-label">Medium</p></div>
        <div className="cyber-card text-center"><p className="cyber-stat text-cyber-green">{threatData.reduce((s, t) => s + (t.confidence || 1 > 0 ? 1 : 0), 0)}</p><p className="cyber-label">Total (24h)</p></div>
      </div>

      {/* Threat Table */}
      <div className="cyber-card">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-white">Threat Alerts</h3>
            <div className="flex gap-1">
              {['all', 'critical', 'high', 'medium'].map(s => (
                <button key={s} onClick={() => setFilter(s)}
                  className={`px-2 py-1 rounded text-xs font-mono capitalize ${filter === s ? 'bg-cyber-green/20 text-cyber-green' : 'text-cyber-muted hover:text-cyber-text'}`}>
                  {s}
                </button>
              ))}
            </div>
          </div>
          <button className="text-xs font-mono text-cyber-muted hover:text-cyber-green flex items-center gap-1">
            <RefreshCw className="w-3 h-3" /> Refresh
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-cyber-muted text-xs font-mono uppercase border-b border-cyber-border">
                <th className="text-left py-3 px-3">Severity</th>
                <th className="text-left py-3 px-3">Alert Type</th>
                <th className="text-left py-3 px-3">Source IP</th>
                <th className="text-left py-3 px-3">Dest IP</th>
                <th className="text-left py-3 px-3">Protocol</th>
                <th className="text-left py-3 px-3">MITRE</th>
                <th className="text-left py-3 px-3">Score</th>
                <th className="text-left py-3 px-3">Status</th>
                <th className="text-left py-3 px-3">Time</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(threat => (
                <tr key={threat.id} className="border-b border-cyber-border/50 hover:bg-cyber-dark/30 transition-colors">
                  <td className="py-3 px-3">
                    <span className={`cyber-badge ${threat.severity === 'critical' ? 'cyber-badge-critical' : threat.severity === 'high' ? 'cyber-badge-high' : threat.severity === 'medium' ? 'cyber-badge-medium' : 'cyber-badge-low'}`}>
                      {threat.severity}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-medium text-white">{threat.alert_type || threat.type}</td>
                  <td className="py-3 px-3 font-mono text-xs">{threat.source_ip || threat.srcIp}</td>
                  <td className="py-3 px-3 font-mono text-xs">{threat.destination_ip || threat.dstIp}</td>
                  <td className="py-3 px-3 font-mono text-xs">{threat.protocol}/{threat.destination_port || threat.port || '?'}</td>
                  <td className="py-3 px-3">
                    <span className="cyber-badge bg-blue-500/20 text-blue-400 border-blue-500/30">{threat.mitre_technique || threat.mitre}</span>
                  </td>
                  <td className="py-3 px-3 font-mono text-xs">
                    <div className="flex items-center gap-2">
                      <div className="w-12 h-1.5 bg-cyber-dark rounded-full overflow-hidden">
                        <div className={`h-full rounded-full ${(threat.confidence || threat.score) > 0.9 ? 'bg-red-500' : (threat.confidence || threat.score) > 0.7 ? 'bg-orange-500' : 'bg-yellow-500'}`}
                          style={{ width: `${((threat.confidence || threat.score || 0.5) * 100)}%` }} />
                      </div>
                      <span>{(threat.confidence || threat.score || 0).toFixed(2)}</span>
                    </div>
                  </td>
                  <td className="py-3 px-3">
                    <span className={`text-xs font-mono ${threat.status === 'escalated' ? 'text-red-400' : threat.status === 'investigating' ? 'text-yellow-400' : threat.status === 'open' ? 'text-cyber-green' : 'text-cyber-muted'}`}>
                      {threat.status || 'open'}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-mono text-xs text-cyber-muted">{(threat.timestamp || '').slice(11, 19) || threat.time || '--:--:--'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
