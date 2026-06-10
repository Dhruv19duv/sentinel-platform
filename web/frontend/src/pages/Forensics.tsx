import { FileText, Clock, Shield, User } from 'lucide-react'

export default function Forensics() {
  const cases = [
    { id: 'FR-2026-001A2B', title: 'Ransomware Investigation — Finance Dept', status: 'investigating', severity: 'critical', investigator: 'Sr. Analyst', evidence: 12, created: '2026-06-08' },
    { id: 'FR-2026-001A2C', title: 'Data Exfiltration — HR Server', status: 'open', severity: 'high', investigator: 'Analyst', evidence: 5, created: '2026-06-09' },
    { id: 'FR-2026-001A2D', title: 'Insider Threat — Code Repository', status: 'pending_review', severity: 'high', investigator: 'Lead Analyst', evidence: 8, created: '2026-06-07' },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Digital Forensics Engine</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">Post-attack analysis • Court-ready reports • Chain of custody</p>
        </div>
        <button className="cyber-btn-primary flex items-center gap-2">
          <FileText className="w-4 h-4" />
          <span>New Case</span>
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="cyber-card text-center"><p className="cyber-stat text-red-400">3</p><p className="cyber-label">Active Cases</p></div>
        <div className="cyber-card text-center"><p className="cyber-stat text-blue-400">25</p><p className="cyber-label">Evidence Items</p></div>
        <div className="cyber-card text-center"><p className="cyber-stat text-cyber-green">156</p><p className="cyber-label">Reports Generated</p></div>
        <div className="cyber-card text-center"><p className="cyber-stat text-purple-400">99.8%</p><p className="cyber-label">Conviction Rate</p></div>
      </div>

      <div className="cyber-card">
        <h3 className="text-sm font-semibold text-white mb-4">Active Investigations</h3>
        <div className="space-y-4">
          {cases.map(c => (
            <div key={c.id} className="flex items-center justify-between p-4 bg-cyber-dark/50 rounded-lg border border-cyber-border/50 hover:border-cyber-green/20 transition-colors">
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-2">
                  <span className="cyber-badge text-[10px]">
                    {c.severity === 'critical' ? 'cyber-badge-critical' :
                     c.severity === 'high' ? 'cyber-badge-high' : 'cyber-badge-medium'}
                    {c.severity.toUpperCase()}
                  </span>
                  <span className="text-sm font-medium text-white">{c.title}</span>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono text-cyber-muted">
                  <span className="flex items-center gap-1"><FileText className="w-3 h-3" /> {c.id}</span>
                  <span className="flex items-center gap-1"><User className="w-3 h-3" /> {c.investigator}</span>
                  <span className="flex items-center gap-1"><Clock className="w-3 h-3" /> {c.created}</span>
                  <span className="flex items-center gap-1"><Shield className="w-3 h-3" /> {c.evidence} items</span>
                </div>
              </div>
              <div className="flex items-center gap-3">
                <span className={`text-xs font-mono px-2 py-1 rounded ${
                  c.status === 'investigating' ? 'bg-yellow-500/20 text-yellow-400' :
                  c.status === 'open' ? 'bg-blue-500/20 text-blue-400' :
                  'bg-purple-500/20 text-purple-400'
                }`}>{c.status.replace('_', ' ')}</span>
                <button className="text-xs text-cyber-green hover:text-cyber-green/80">View →</button>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="cyber-card">
          <h3 className="text-sm font-semibold text-white mb-4">Chain of Custody (Latest)</h3>
          <div className="space-y-2 text-xs font-mono text-cyber-muted">
            {[
              { time: '2026-06-10 12:34', action: 'Evidence acquired', by: 'Analyst', hash: 'sha256:a1b2c3d4...' },
              { time: '2026-06-10 14:20', action: 'Evidence transferred', by: 'Lead Analyst', hash: 'sha256:a1b2c3d4...' },
              { time: '2026-06-10 15:45', action: 'Analysis started', by: 'Sr. Analyst', hash: 'sha256:a1b2c3d4...' },
            ].map((entry, i) => (
              <div key={i} className="flex items-center gap-3 py-2 border-b border-cyber-border/50 last:border-0">
                <div className="w-1 h-1 rounded-full bg-cyber-green" />
                <span className="w-40">{entry.time}</span>
                <span className="flex-1 text-cyber-text">{entry.action}</span>
                <span className="w-24 text-right">{entry.by}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="cyber-card">
          <h3 className="text-sm font-semibold text-white mb-4">Evidence Summary</h3>
          <div className="space-y-2 text-xs font-mono">
            {[
              { type: 'Disk Image', count: 3, size: '450 GB' },
              { type: 'Memory Dump', count: 5, size: '128 GB' },
              { type: 'PCAP Files', count: 12, size: '2.3 TB' },
              { type: 'Log Files', count: 8, size: '45 MB' },
              { type: 'Artifacts', count: 15, size: '1.2 GB' },
            ].map((ev, i) => (
              <div key={i} className="flex items-center justify-between py-2 border-b border-cyber-border/50 last:border-0">
                <span className="text-cyber-text">{ev.type}</span>
                <div className="flex gap-4 text-cyber-muted">
                  <span>{ev.count} files</span>
                  <span>{ev.size}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
