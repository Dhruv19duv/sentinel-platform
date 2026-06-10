import { useState } from 'react'
import { Siren, Filter, Download, Play, StopCircle, RefreshCw } from 'lucide-react'

const threatData = [
  { id: 'ALT-001', type: 'Port Scan', severity: 'high', srcIp: '45.33.32.156', dstIp: '10.0.0.5', protocol: 'TCP', port: 4444, time: '12:34:22', status: 'investigating', mitre: 'T1046', score: 0.85 },
  { id: 'ALT-002', type: 'Malware C2', severity: 'critical', srcIp: '10.0.0.15', dstIp: '185.234.72.18', protocol: 'TCP', port: 8080, time: '12:32:15', status: 'open', mitre: 'T1071', score: 0.95 },
  { id: 'ALT-003', type: 'DNS Tunneling', severity: 'high', srcIp: '10.0.0.22', dstIp: '8.8.8.8', protocol: 'UDP', port: 53, time: '12:28:44', status: 'open', mitre: 'T1572', score: 0.78 },
  { id: 'ALT-004', type: 'Brute Force', severity: 'high', srcIp: '103.235.46.91', dstIp: '10.0.0.50', protocol: 'TCP', port: 22, time: '12:25:01', status: 'open', mitre: 'T1110', score: 0.82 },
  { id: 'ALT-005', type: 'Data Exfiltration', severity: 'critical', srcIp: '10.0.0.100', dstIp: '198.51.100.23', protocol: 'ICMP', port: 0, time: '12:20:33', status: 'escalated', mitre: 'T1048', score: 0.92 },
  { id: 'ALT-006', type: 'Web Exploit', severity: 'critical', srcIp: '185.220.101.45', dstIp: '10.0.0.80', protocol: 'TCP', port: 443, time: '12:15:10', status: 'open', mitre: 'T1190', score: 0.97 },
  { id: 'ALT-007', type: 'DGA Domain', severity: 'medium', srcIp: '10.0.0.30', dstIp: '1.2.3.4', protocol: 'UDP', port: 53, time: '12:10:22', status: 'open', mitre: 'T1568', score: 0.65 },
]

export default function Threats() {
  const [filter, setFilter] = useState('all')

  const filtered = filter === 'all' ? threatData : threatData.filter(t => t.severity === filter)

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Network Threat Detection</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">Real-time packet analysis • Signature & ML detection</p>
        </div>
        <div className="flex items-center gap-3">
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

      {/* Threat stats */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
        <div className="cyber-card text-center">
          <p className="cyber-stat text-red-400">7</p>
          <p className="cyber-label">Active Threats</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-red-500">3</p>
          <p className="cyber-label">Critical</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-orange-400">3</p>
          <p className="cyber-label">High</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-yellow-400">1</p>
          <p className="cyber-label">Medium</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-cyber-green">1247</p>
          <p className="cyber-label">Total (24h)</p>
        </div>
      </div>

      {/* Threat table */}
      <div className="cyber-card">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-white">Threat Alerts</h3>
            <div className="flex gap-1">
              {['all', 'critical', 'high', 'medium'].map(s => (
                <button
                  key={s}
                  onClick={() => setFilter(s)}
                  className={`px-2 py-1 rounded text-xs font-mono capitalize ${
                    filter === s ? 'bg-cyber-green/20 text-cyber-green' : 'text-cyber-muted hover:text-cyber-text'
                  }`}
                >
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
                    <span className={`cyber-badge ${
                      threat.severity === 'critical' ? 'cyber-badge-critical' :
                      threat.severity === 'high' ? 'cyber-badge-high' :
                      threat.severity === 'medium' ? 'cyber-badge-medium' : 'cyber-badge-low'
                    }`}>
                      {threat.severity}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-medium text-white">{threat.type}</td>
                  <td className="py-3 px-3 font-mono text-xs">{threat.srcIp}</td>
                  <td className="py-3 px-3 font-mono text-xs">{threat.dstIp}</td>
                  <td className="py-3 px-3 font-mono text-xs">{threat.protocol}/{threat.port}</td>
                  <td className="py-3 px-3">
                    <span className="cyber-badge bg-blue-500/20 text-blue-400 border-blue-500/30">{threat.mitre}</span>
                  </td>
                  <td className="py-3 px-3 font-mono text-xs">
                    <div className="flex items-center gap-2">
                      <div className="w-12 h-1.5 bg-cyber-dark rounded-full overflow-hidden">
                        <div className={`h-full rounded-full ${
                          threat.score > 0.9 ? 'bg-red-500' :
                          threat.score > 0.7 ? 'bg-orange-500' :
                          threat.score > 0.5 ? 'bg-yellow-500' : 'bg-blue-500'
                        }`} style={{ width: `${threat.score * 100}%` }} />
                      </div>
                      <span>{threat.score.toFixed(2)}</span>
                    </div>
                  </td>
                  <td className="py-3 px-3">
                    <span className={`text-xs font-mono ${
                      threat.status === 'escalated' ? 'text-red-400' :
                      threat.status === 'investigating' ? 'text-yellow-400' :
                      threat.status === 'open' ? 'text-cyber-green' : 'text-cyber-muted'
                    }`}>
                      {threat.status}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-mono text-xs text-cyber-muted">{threat.time}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
