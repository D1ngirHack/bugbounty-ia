import React from 'react'
import { NavLink, Route, Routes } from 'react-router-dom'
import Dashboard from './pages/Dashboard'
import Project from './pages/Project'
import Resources from './pages/Resources'
import Settings from './pages/Settings'

export default function App() {
  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="logo">
          <div className="logo-mark">🛡</div>
          <div>
            <div className="logo-name">BugBounty AI</div>
            <div className="logo-sub">Recon · Report</div>
          </div>
        </div>
        <NavLink to="/" end className={({ isActive }) => `navlink${isActive ? ' active' : ''}`}>
          <span>🗂️</span> Proyectos
        </NavLink>
        <NavLink to="/resources" className={({ isActive }) => `navlink${isActive ? ' active' : ''}`}>
          <span>📚</span> Recursos
        </NavLink>
        <NavLink to="/settings" className={({ isActive }) => `navlink${isActive ? ' active' : ''}`}>
          <span>⚙️</span> Ajustes
        </NavLink>
        <a className="navlink" href="/api/user-guide.pdf" target="_blank" rel="noreferrer">
          <span>📘</span> Guía de uso (PDF)
        </a>
        <div className="sidebar-foot">
          Solo para programas autorizados. <br />Respeta siempre el scope.
        </div>
      </aside>
      <main className="main">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/project/:id" element={<Project />} />
          <Route path="/resources" element={<Resources />} />
          <Route path="/settings" element={<Settings />} />
        </Routes>
      </main>
    </div>
  )
}
