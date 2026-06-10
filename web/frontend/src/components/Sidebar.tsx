import { NavLink } from 'react-router-dom'
import {
  Shield, Activity, FileText,
  ChevronLeft, ChevronRight,
  BarChart3, Target, Siren, Radio,
} from 'lucide-react'

interface SidebarProps {
  collapsed: boolean
  onToggle: () => void
}

const navItems = [
  { path: '/', label: 'Overview', icon: Activity },
  { path: '/network-detection', label: 'Net Detection', icon: Radio },
  { path: '/threats', label: 'Threat Detection', icon: Siren },
  { path: '/siem', label: 'SIEM & Logs', icon: BarChart3 },
  { path: '/vulnerabilities', label: 'Vulnerabilities', icon: Target },
  { path: '/forensics', label: 'Forensics', icon: FileText },
  { path: '/compliance', label: 'Compliance', icon: Shield },
]

const bottomItems: { path: string; label: string; icon: React.ComponentType<{ className?: string }> }[] = []

export default function Sidebar({ collapsed, onToggle }: SidebarProps) {
  return (
    <aside
      className={`${
        collapsed ? 'w-16' : 'w-64'
      } bg-cyber-darker border-r border-cyber-border flex flex-col transition-all duration-300 ease-in-out`}
    >
      {/* Logo */}
      <div className="h-16 flex items-center px-4 border-b border-cyber-border">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-cyber-green/20 border border-cyber-green/40 flex items-center justify-center shrink-0">
            <Shield className="w-5 h-5 text-cyber-green" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <h1 className="font-bold text-sm tracking-wider text-white truncate">SENTINEL</h1>
              <p className="text-[10px] text-cyber-muted font-mono truncate">v1.0.0 • Enterprise</p>
            </div>
          )}
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 py-4 px-2 space-y-1">
        {navItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3 py-2.5 rounded-lg transition-all duration-200 ${
                isActive
                  ? 'bg-cyber-green/10 text-cyber-green border border-cyber-green/20'
                  : 'text-cyber-muted hover:text-cyber-text hover:bg-cyber-card/50 border border-transparent'
              } ${collapsed ? 'justify-center px-2' : ''}`
            }
          >
            <item.icon className="w-5 h-5 shrink-0" />
            {!collapsed && <span className="text-sm font-medium truncate">{item.label}</span>}
          </NavLink>
        ))}

        {/* Status indicator */}
        {!collapsed && (
          <div className="mt-6 px-3 py-3 bg-cyber-card/50 rounded-lg border border-cyber-border">
            <div className="flex items-center gap-2 mb-1">
              <div className="w-2 h-2 rounded-full bg-cyber-green animate-pulse" />
              <span className="text-xs font-mono text-cyber-green">All Systems Nominal</span>
            </div>
            <div className="text-[10px] text-cyber-muted font-mono">
              Uptime: 24d 13h 42m
            </div>
          </div>
        )}
      </nav>

      {/* Bottom section */}
      <div className="border-t border-cyber-border py-2 px-2 space-y-1">
        {bottomItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={`flex items-center gap-3 px-3 py-2 rounded-lg text-cyber-muted hover:text-cyber-text hover:bg-cyber-card/50 transition-all ${
              collapsed ? 'justify-center px-2' : ''
            }`}
          >
            <item.icon className="w-5 h-5 shrink-0" />
            {!collapsed && <span className="text-sm">{item.label}</span>}
          </NavLink>
        ))}

        {/* Collapse toggle */}
        <button
          onClick={onToggle}
          className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-cyber-muted hover:text-cyber-text hover:bg-cyber-card/50 transition-all mt-1"
        >
          {collapsed ? (
            <ChevronRight className="w-5 h-5 mx-auto" />
          ) : (
            <>
              <ChevronLeft className="w-5 h-5 shrink-0" />
              <span className="text-sm">Collapse</span>
            </>
          )}
        </button>
      </div>
    </aside>
  )
}
