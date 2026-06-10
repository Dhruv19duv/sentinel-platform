import { useState, useEffect } from 'react'
import {
  Activity, AlertTriangle, Shield, Globe, Server,
  TrendingUp, TrendingDown, ArrowUp, ArrowDown,
  Zap, Lock, Users, FileText, Siren, Eye,
} from 'lucide-react'

// Stat card component
function StatCard({ icon: Icon, label, value, change, changeType, color }: any) {
  return (
    <div className="cyber-card hover:border-cyber-green/30 transition-all duration-300">
      <div className="flex items-start justify-between mb-3">
        <div className={`p-2 rounded-lg ${color}`}>
          <Icon className="w-5 h-5" />
        </div>
        {change !== undefined && (
          <span className={`flex items-center gap-1 text-xs font-mono ${
            changeType === 'up' ? 'text-red-400' : 'text-cyber-green'
          }`}>
            {changeType === 'up' ? <ArrowUp className="w-3 h-3" /> : <ArrowDown className="w-3 h-3" />}
            {change}%
          </span>
        )}
      </div>
      <div className="space-y-1">
        <p className="cyber-stat">{value.toLocaleString()}</p>
        <p className="cyber-label">{label}</p>
      </div>
    </div>
  )
}

// Alert severity bar
function SeverityBar({ label, count, total, color }: { label: string; count: number; total: number; color: string }) {
  const pct = total > 0 ? (count / total) * 100 : 0
  return (
    <div className="flex items-center gap-3">
      <span className="text-xs font-mono w-16 text-cyber-muted">{label}</span>
      <div className="flex-1 h-2 bg-cyber-dark rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${color}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="text-xs font-mono w-16 text-right text-cyber-text">{count.toLocaleString()}</span>
    </div>
  )
}

// MITRE ATT&CK coverage badge
function MitreBadge({ technique, name, status }: { technique: string; name: string; status: 'detected' | 'monitored' | 'missed' }) {
  const colors = {
    detected: 'bg-cyber-green/20 text-cyber-green border-cyber-green/30',
    monitored: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
    missed: 'bg-red-500/20 text-red-400 border-red-500/30',
  }
  return (
    <div className={`cyber-badge ${colors[status]} flex items-center gap-1.5`}>
      <span className="font-semibold">{technique}</span>
      <span className="opacity-60">•</span>
      <span>{name}</span>
    </div>
  )
}

// Recent alert row
function AlertRow({ time, type, severity, source, description }: any) {
  const severityColors: Record<string, string> = {
    critical: 'cyber-badge-critical',
    high: 'cyber-badge-high',
    medium: 'cyber-badge-medium',
    low: 'cyber-badge-low',
  }
  return (
    <div className="flex items-center gap-4 px-4 py-3 hover:bg-cyber-dark/50 rounded-lg transition-colors border-b border-cyber-border/50 last:border-0">
      <div className={`w-2 h-2 rounded-full shrink-0 ${
        severity === 'critical' ? 'bg-red-500 animate-pulse' :
        severity === 'high' ? 'bg-orange-500' :
        severity === 'medium' ? 'bg-yellow-500' : 'bg-blue-500'
      }`} />
      <span className={`${severityColors[severity] || 'cyber-badge-low'} shrink-0`}>{severity.toUpperCase()}</span>
      <span className="text-sm font-medium text-cyber-text min-w-[120px]">{type}</span>
      <span className="text-sm text-cyber-muted font-mono truncate flex-1">{description}</span>
      <span className="text-xs text-cyber-muted font-mono shrink-0">{source}</span>
      <span className="text-xs text-cyber-muted font-mono shrink-0">{time}</span>
    </div>
  )
}

export default function Overview() {
  const [metrics, setMetrics] = useState({
    alerts: { total: 1247, critical: 23, high: 156, medium: 445, low: 623 },
    packets: 15823456,
    threats: 892,
    incidents: 7,
    compliance: 87.5,
    activeFlows: 452,
    uniqueSources: 128,
  })

  const recentAlerts = [
    { time: '12:34:22', type: 'Port Scan', severity: 'high', source: '45.33.32.156', description: 'Port scan detected from external IP targeting port 22, 80, 443' },
    { time: '12:32:15', type: 'Malware C2', severity: 'critical', source: '10.0.0.15 → 185.234.72.18', description: 'Connection to known C2 infrastructure - CobaltStrike beacon' },
    { time: '12:28:44', type: 'DNS Tunneling', severity: 'high', source: '10.0.0.22', description: 'Suspicious DNS queries with high entropy subdomains' },
    { time: '12:25:01', type: 'Brute Force', severity: 'high', source: '103.235.46.91', description: 'SSH brute force: 847 attempts in 5 minutes' },
    { time: '12:20:33', type: 'Data Exfil', severity: 'critical', source: '10.0.0.100 → 198.51.100.23', description: 'Large ICMP packets (1472 bytes) leaving network' },
  ]

  const mitreCoverage = [
    { technique: 'T1046', name: 'Network Scanning', status: 'detected' as const },
    { technique: 'T1071', name: 'App Layer Protocol', status: 'detected' as const },
    { technique: 'T1110', name: 'Brute Force', status: 'detected' as const },
    { technique: 'T1048', name: 'Exfiltration', status: 'detected' as const },
    { technique: 'T1572', name: 'Protocol Tunneling', status: 'detected' as const },
    { technique: 'T1568', name: 'Dynamic Resolution', status: 'monitored' as const },
    { technique: 'T1190', name: 'Exploit Public App', status: 'monitored' as const },
  ]

  return (
    <div className="space-y-6">
      {/* Page header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Operations Center</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">
            {new Date().toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })} • Real-time monitoring
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button className="cyber-btn-primary flex items-center gap-2">
            <Eye className="w-4 h-4" />
            <span>Launch Investigation</span>
          </button>
        </div>
      </div>

      {/* Stats grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          icon={Siren} label="Total Alerts" value={metrics.alerts.total}
          change={12} changeType="up" color="bg-red-500/20 text-red-400"
        />
        <StatCard
          icon={Activity} label="Packets Processed" value={metrics.packets}
          change={8} changeType="up" color="bg-blue-500/20 text-blue-400"
        />
        <StatCard
          icon={Shield} label="Threats Blocked" value={metrics.threats}
          change={15} changeType="up" color="bg-cyber-green/20 text-cyber-green"
        />
        <StatCard
          icon={Lock} label="Compliance Score" value={`${metrics.compliance}%`}
          change={2} changeType="down" color="bg-purple-500/20 text-purple-400"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Alert severity distribution */}
        <div className="cyber-card lg:col-span-1">
          <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-yellow-400" />
            Alert Severity
          </h3>
          <div className="space-y-3">
            <SeverityBar label="Critical" count={23} total={1247} color="bg-red-500" />
            <SeverityBar label="High" count={156} total={1247} color="bg-orange-500" />
            <SeverityBar label="Medium" count={445} total={1247} color="bg-yellow-500" />
            <SeverityBar label="Low" count={623} total={1247} color="bg-blue-500" />
          </div>
          <div className="mt-4 pt-4 border-t border-cyber-border">
            <div className="flex justify-between text-xs font-mono text-cyber-muted">
              <span>Auto-resolved: 342 (27.4%)</span>
              <span>Active: 905</span>
            </div>
          </div>
        </div>

        {/* MITRE ATT&CK Coverage */}
        <div className="cyber-card lg:col-span-1">
          <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyber-green" />
            MITRE ATT&CK Coverage
          </h3>
          <div className="flex flex-wrap gap-2">
            {mitreCoverage.map((m) => (
              <MitreBadge key={m.technique} {...m} />
            ))}
          </div>
          <div className="mt-4 pt-4 border-t border-cyber-border">
            <div className="flex items-center gap-4 text-xs font-mono text-cyber-muted">
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-cyber-green" /> Detected: 5
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-yellow-400" /> Monitored: 2
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-red-500" /> Missed: 0
              </span>
            </div>
          </div>
        </div>

        {/* System Status */}
        <div className="cyber-card lg:col-span-1">
          <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
            <Server className="w-4 h-4 text-cyber-green" />
            System Status
          </h3>
          <div className="space-y-3">
            {[
              { name: 'Packet Sniffer', status: 'online', uptime: '24d 13h', load: '42%' },
              { name: 'ML Engine', status: 'online', uptime: '24d 13h', load: '68%' },
              { name: 'SIEM Pipeline', status: 'online', uptime: '24d 13h', load: '55%' },
              { name: 'Threat Intel', status: 'online', uptime: '24d 12h', load: '23%' },
              { name: 'SOAR Engine', status: 'online', uptime: '24d 10h', load: '15%' },
              { name: 'Forensics DB', status: 'online', uptime: '30d 0h', load: '31%' },
            ].map((svc) => (
              <div key={svc.name} className="flex items-center justify-between py-1.5">
                <div className="flex items-center gap-2">
                  <div className="w-1.5 h-1.5 rounded-full bg-cyber-green animate-pulse" />
                  <span className="text-xs font-mono text-cyber-text">{svc.name}</span>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-[10px] font-mono text-cyber-muted">{svc.uptime}</span>
                  <div className="w-16 h-1.5 bg-cyber-dark rounded-full overflow-hidden">
                    <div
                      className="h-full bg-cyber-green/60 rounded-full"
                      style={{ width: svc.load }}
                    />
                  </div>
                  <span className="text-[10px] font-mono text-cyber-muted w-8 text-right">{svc.load}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Alerts */}
      <div className="cyber-card">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Siren className="w-4 h-4 text-red-400" />
            Recent Alerts
          </h3>
          <button className="text-xs font-mono text-cyber-green hover:text-cyber-green/80 transition-colors">
            View All →
          </button>
        </div>
        <div className="space-y-0 -mx-4">
          {recentAlerts.map((alert, i) => (
            <AlertRow key={i} {...alert} />
          ))}
        </div>
      </div>

      {/* Quick actions */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <button className="cyber-card flex items-center gap-3 hover:border-cyber-green/40 group">
          <div className="p-2 rounded-lg bg-cyber-green/20 text-cyber-green group-hover:scale-110 transition-transform">
            <Zap className="w-5 h-5" />
          </div>
          <div className="text-left">
            <p className="text-sm font-medium text-white">Quick Scan</p>
            <p className="text-[10px] font-mono text-cyber-muted">Scan critical assets</p>
          </div>
        </button>
        <button className="cyber-card flex items-center gap-3 hover:border-cyber-green/40 group">
          <div className="p-2 rounded-lg bg-blue-500/20 text-blue-400 group-hover:scale-110 transition-transform">
            <FileText className="w-5 h-5" />
          </div>
          <div className="text-left">
            <p className="text-sm font-medium text-white">Compliance Report</p>
            <p className="text-[10px] font-mono text-cyber-muted">Generate ISO 27001 report</p>
          </div>
        </button>
        <button className="cyber-card flex items-center gap-3 hover:border-cyber-green/40 group">
          <div className="p-2 rounded-lg bg-purple-500/20 text-purple-400 group-hover:scale-110 transition-transform">
            <Globe className="w-5 h-5" />
          </div>
          <div className="text-left">
            <p className="text-sm font-medium text-white">Threat Intel</p>
            <p className="text-[10px] font-mono text-cyber-muted">Latest IOC feed: 154 new</p>
          </div>
        </button>
        <button className="cyber-card flex items-center gap-3 hover:border-cyber-green/40 group">
          <div className="p-2 rounded-lg bg-yellow-500/20 text-yellow-400 group-hover:scale-110 transition-transform">
            <Users className="w-5 h-5" />
          </div>
          <div className="text-left">
            <p className="text-sm font-medium text-white">Incident Team</p>
            <p className="text-[10px] font-mono text-cyber-muted">7 active incidents</p>
          </div>
        </button>
      </div>
    </div>
  )
}
