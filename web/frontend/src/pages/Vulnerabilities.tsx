import { Target, Shield, AlertTriangle, CheckCircle } from 'lucide-react'

export default function Vulnerabilities() {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Vulnerability Scanner</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">Proactive weakness discovery • CVE matching • CVSS scoring</p>
        </div>
        <button className="cyber-btn-primary flex items-center gap-2">
          <Target className="w-4 h-4" />
          <span>New Scan</span>
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="cyber-card text-center">
          <p className="cyber-stat text-red-500">23</p>
          <p className="cyber-label flex items-center justify-center gap-1"><AlertTriangle className="w-3 h-3" /> Critical</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-orange-400">89</p>
          <p className="cyber-label">High</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-yellow-400">234</p>
          <p className="cyber-label">Medium</p>
        </div>
        <div className="cyber-card text-center">
          <p className="cyber-stat text-cyber-green">156</p>
          <p className="cyber-label flex items-center justify-center gap-1"><CheckCircle className="w-3 h-3" /> Remediated</p>
        </div>
      </div>

      <div className="cyber-card">
        <h3 className="text-sm font-semibold text-white mb-4">Recent Scan Results</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-cyber-muted text-xs font-mono uppercase border-b border-cyber-border">
                <th className="text-left py-3 px-3">CVE</th>
                <th className="text-left py-3 px-3">Severity</th>
                <th className="text-left py-3 px-3">CVSS</th>
                <th className="text-left py-3 px-3">Host</th>
                <th className="text-left py-3 px-3">Port</th>
                <th className="text-left py-3 px-3">Service</th>
                <th className="text-left py-3 px-3">Status</th>
              </tr>
            </thead>
            <tbody>
              {[
                { cve: 'CVE-2024-21626', severity: 'critical', cvss: 9.8, host: '10.0.0.50', port: 443, service: 'nginx 1.22', status: 'open' },
                { cve: 'CVE-2024-3094', severity: 'critical', cvss: 9.1, host: '10.0.0.100', port: 22, service: 'OpenSSH 9.2', status: 'in_progress' },
                { cve: 'CVE-2024-23897', severity: 'high', cvss: 7.5, host: '10.0.0.75', port: 8080, service: 'Jenkins 2.440', status: 'open' },
                { cve: 'CVE-2024-27198', severity: 'critical', cvss: 9.8, host: '10.0.0.80', port: 8443, service: 'TeamCity 2023.11', status: 'open' },
                { cve: 'CVE-2024-20931', severity: 'high', cvss: 7.5, host: '10.0.0.90', port: 1521, service: 'Oracle DB 19c', status: 'remediated' },
              ].map((v, i) => (
                <tr key={i} className="border-b border-cyber-border/50 hover:bg-cyber-dark/30">
                  <td className="py-3 px-3 font-mono text-xs text-blue-400">{v.cve}</td>
                  <td className="py-3 px-3">
                    <span className={`cyber-badge ${
                      v.severity === 'critical' ? 'cyber-badge-critical' : 'cyber-badge-high'
                    }`}>{v.severity}</span>
                  </td>
                  <td className="py-3 px-3 font-mono text-xs">
                    <span className={v.cvss >= 9 ? 'text-red-400' : 'text-orange-400'}>{v.cvss}</span>
                  </td>
                  <td className="py-3 px-3 font-mono text-xs">{v.host}</td>
                  <td className="py-3 px-3 font-mono text-xs">{v.port}</td>
                  <td className="py-3 px-3 font-mono text-xs">{v.service}</td>
                  <td className="py-3 px-3">
                    <span className={`text-xs font-mono ${
                      v.status === 'open' ? 'text-red-400' :
                      v.status === 'in_progress' ? 'text-yellow-400' : 'text-cyber-green'
                    }`}>{v.status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
