import { Shield, CheckCircle, XCircle, AlertTriangle, FileText, Download } from 'lucide-react'

const frameworks = [
  {
    name: 'ISO 27001:2022', score: 92, status: 'compliant', controls: { passed: 105, total: 114 },
    color: 'text-cyber-green', icon: Shield, lastAudit: '2026-05-15',
  },
  {
    name: 'SOC 2 Type II', score: 88, status: 'partial', controls: { passed: 22, total: 25 },
    color: 'text-yellow-400', icon: Shield, lastAudit: '2026-04-20',
  },
  {
    name: 'PCI-DSS v4.0', score: 85, status: 'partial', controls: { passed: 255, total: 300 },
    color: 'text-yellow-400', icon: Shield, lastAudit: '2026-05-01',
  },
  {
    name: 'GDPR', score: 90, status: 'compliant', controls: { passed: 89, total: 99 },
    color: 'text-cyber-green', icon: Shield, lastAudit: '2026-06-01',
  },
  {
    name: 'IT Act 2000', score: 94, status: 'compliant', controls: { passed: 17, total: 18 },
    color: 'text-cyber-green', icon: Shield, lastAudit: '2026-05-28',
  },
]

export default function Compliance() {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Compliance & Governance</h1>
          <p className="text-sm text-cyber-muted mt-1 font-mono">ISO 27001 • SOC 2 • PCI-DSS • GDPR • IT Act 2000</p>
        </div>
        <button className="cyber-btn-primary flex items-center gap-2">
          <FileText className="w-4 h-4" />
          <span>Generate Report</span>
        </button>
      </div>

      {/* Overall score */}
      <div className="cyber-card text-center py-8">
        <div className="relative inline-flex items-center justify-center mb-4">
          <svg className="w-32 h-32 transform -rotate-90">
            <circle cx="64" cy="64" r="56" fill="none" stroke="#1f2937" strokeWidth="8" />
            <circle cx="64" cy="64" r="56" fill="none" stroke="#22c55e" strokeWidth="8"
              strokeDasharray={`${2 * Math.PI * 56 * 0.875} ${2 * Math.PI * 56 * 0.125}`}
              strokeLinecap="round" />
          </svg>
          <div className="absolute flex flex-col items-center">
            <span className="text-4xl font-bold text-white font-mono">87.5%</span>
            <span className="text-xs font-mono text-cyber-muted">Overall Score</span>
          </div>
        </div>
        <div className="flex items-center justify-center gap-6 text-xs font-mono">
          <span className="flex items-center gap-1 text-cyber-green"><CheckCircle className="w-3 h-3" /> 3 Compliant</span>
          <span className="flex items-center gap-1 text-yellow-400"><AlertTriangle className="w-3 h-3" /> 2 Partial</span>
          <span className="flex items-center gap-1 text-red-400"><XCircle className="w-3 h-3" /> 0 Non-Compliant</span>
        </div>
      </div>

      {/* Framework cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {frameworks.map(fw => (
          <div key={fw.name} className="cyber-card">
            <div className="flex items-start justify-between mb-4">
              <div className="flex items-center gap-3">
                <div className={`p-2 rounded-lg bg-opacity-20 ${fw.color} bg-current`}>
                  <fw.icon className={`w-5 h-5 ${fw.color}`} />
                </div>
                <div>
                  <p className="text-sm font-semibold text-white">{fw.name}</p>
                  <p className="text-[10px] font-mono text-cyber-muted">Last audit: {fw.lastAudit}</p>
                </div>
              </div>
              <div className="text-right">
                <p className={`text-2xl font-bold font-mono ${fw.color}`}>{fw.score}%</p>
                <span className={`cyber-badge text-[10px] ${
                  fw.status === 'compliant' ? 'bg-cyber-green/20 text-cyber-green border-cyber-green/30' :
                  'bg-yellow-500/20 text-yellow-400 border-yellow-500/30'
                }`}>{fw.status}</span>
              </div>
            </div>
            <div className="space-y-2">
              <div className="flex justify-between text-xs font-mono text-cyber-muted">
                <span>Control Coverage</span>
                <span>{fw.controls.passed}/{fw.controls.total}</span>
              </div>
              <div className="h-2 bg-cyber-dark rounded-full overflow-hidden">
                <div
                  className={`h-full rounded-full ${fw.status === 'compliant' ? 'bg-cyber-green' : 'bg-yellow-400'}`}
                  style={{ width: `${(fw.controls.passed / fw.controls.total) * 100}%` }}
                />
              </div>
            </div>
            <div className="mt-4 pt-4 border-t border-cyber-border">
              <button className="w-full text-xs font-mono text-cyber-green hover:text-cyber-green/80 flex items-center justify-center gap-1">
                <Download className="w-3 h-3" /> Download Report
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
