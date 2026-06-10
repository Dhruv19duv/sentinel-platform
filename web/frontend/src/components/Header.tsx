import { useState } from 'react'
import { Search, Bell, Moon, Sun, Menu } from 'lucide-react'

export default function Header() {
  const [searchFocused, setSearchFocused] = useState(false)
  const [notifications] = useState(3)

  return (
    <header className="h-16 bg-cyber-darker border-b border-cyber-border flex items-center justify-between px-6">
      {/* Search */}
      <div className="flex-1 max-w-xl">
        <div
          className={`flex items-center gap-3 px-4 py-2 rounded-lg border transition-all duration-200 ${
            searchFocused
              ? 'border-cyber-green/50 bg-cyber-green/5'
              : 'border-cyber-border bg-cyber-card/50'
          }`}
        >
          <Search className="w-4 h-4 text-cyber-muted" />
          <input
            type="text"
            placeholder="Search alerts, IPs, domains, or events..."
            className="bg-transparent border-none outline-none text-sm text-cyber-text placeholder-cyber-muted w-full"
            onFocus={() => setSearchFocused(true)}
            onBlur={() => setSearchFocused(false)}
          />
          <kbd className="hidden sm:inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-mono text-cyber-muted bg-cyber-dark rounded border border-cyber-border">
            ⌘K
          </kbd>
        </div>
      </div>

      {/* Right section */}
      <div className="flex items-center gap-3 ml-4">
        {/* Threat Level */}
        <div className="hidden md:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-red-500/10 border border-red-500/20">
          <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
          <span className="text-xs font-mono text-red-400 font-semibold">ELEVATED</span>
        </div>

        {/* Quick stats */}
        <div className="hidden lg:flex items-center gap-4 text-xs font-mono text-cyber-muted">
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-cyber-green" />
            15.2K pps
          </span>
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-yellow-500" />
            7 alerts
          </span>
        </div>

        {/* Notifications */}
        <button className="relative p-2 rounded-lg text-cyber-muted hover:text-cyber-text hover:bg-cyber-card/50 transition-all">
          <Bell className="w-5 h-5" />
          {notifications > 0 && (
            <span className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full bg-red-500 text-[10px] font-bold text-white flex items-center justify-center">
              {notifications}
            </span>
          )}
        </button>

        {/* Theme toggle */}
        <button className="p-2 rounded-lg text-cyber-muted hover:text-cyber-text hover:bg-cyber-card/50 transition-all">
          <Moon className="w-5 h-5" />
        </button>

        {/* User avatar */}
        <div className="flex items-center gap-2 pl-3 border-l border-cyber-border">
          <div className="w-8 h-8 rounded-full bg-gradient-to-br from-cyber-green to-cyber-blue flex items-center justify-center">
            <span className="text-xs font-bold text-white">SA</span>
          </div>
          <div className="hidden md:block">
            <p className="text-sm font-medium text-cyber-text">SOC Analyst</p>
            <p className="text-[10px] text-cyber-muted font-mono">admin@sentinel.io</p>
          </div>
        </div>
      </div>
    </header>
  )
}
