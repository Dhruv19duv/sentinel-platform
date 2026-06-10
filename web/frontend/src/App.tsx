import { useState } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import Sidebar from './components/Sidebar'
import Header from './components/Header'
import Overview from './pages/Overview'
import Threats from './pages/Threats'
import SIEM from './pages/SIEM'
import Vulnerabilities from './pages/Vulnerabilities'
import Forensics from './pages/Forensics'
import Compliance from './pages/Compliance'
import NetworkDetection from './pages/NetworkDetection'

function App() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)

  return (
    <div className="flex h-screen bg-cyber-dark overflow-hidden">
      <Sidebar collapsed={sidebarCollapsed} onToggle={() => setSidebarCollapsed(!sidebarCollapsed)} />
      
      <div className="flex-1 flex flex-col overflow-hidden">
        <Header />
        
        <main className="flex-1 overflow-y-auto p-6 grid-bg">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/threats" element={<Threats />} />
            <Route path="/siem" element={<SIEM />} />
            <Route path="/vulnerabilities" element={<Vulnerabilities />} />
            <Route path="/forensics" element={<Forensics />} />
            <Route path="/compliance" element={<Compliance />} />
            <Route path="/network-detection" element={<NetworkDetection />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </div>
  )
}

export default App
