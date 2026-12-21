import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { api } from '../api'
import { Badge, useToast } from '../components/ui'
import ScopeTab from '../components/ScopeTab'
import ScansTab from '../components/ScansTab'
import FindingsTab from '../components/FindingsTab'
import ReportsTab from '../components/ReportsTab'
import MethodologyTab from '../components/MethodologyTab'

const TABS = [
  ['scope', '🎯 Scope'],
  ['scans', '🤖 Escaneos IA'],
  ['methodology', '🧭 Metodología'],
  ['findings', '🐞 Vulnerabilidades'],
  ['reports', '📄 Reportes PDF'],
]

export default function Project() {
  const { id } = useParams()
  const [project, setProject] = useState(null)
  const [tab, setTab] = useState(null)
  const [toast, showToast] = useToast()
  const nav = useNavigate()

  const load = useCallback(() => api.get(`/api/projects/${id}`).then((p) => {
    setProject(p)
    // Something waiting for the person: go straight to it.
    setTab((t) => t || (p.tasks_count > 0 ? 'scans' : 'scope'))
  })
    .catch((e) => showToast(e.message, true)), [id])
  useEffect(() => { load() }, [load])

  if (!project) return <div><span className="spinner" /> Cargando proyecto…</div>

  const remove = async () => {
    if (!confirm(`¿Eliminar el proyecto «${project.name}» con todos sus escaneos y hallazgos?`)) return
    await api.del(`/api/projects/${id}`)
    nav('/')
  }

  return (
    <div>
      {toast}
      <div className="row spread wrap">
        <div>
          <div className="row">
            <h1 style={{ margin: 0 }}>{project.name}</h1>
            <Badge kind="platform">{project.platform}</Badge>
          </div>
          <div className="page-sub" style={{ marginBottom: 0 }}>
            {project.program_url
              ? <a href={project.program_url} target="_blank" rel="noreferrer">{project.program_url}</a>
              : project.description || 'Programa de bug bounty'}
          </div>
        </div>
        <button className="btn danger sm" onClick={remove}>Eliminar proyecto</button>
      </div>

      <div className="tabs">
        {TABS.map(([key, label]) => (
          <div key={key} className={`tab${tab === key ? ' active' : ''}`} onClick={() => setTab(key)}>
            {label}
            {key === 'findings' && project.findings_count > 0 ? ` (${project.findings_count})` : ''}
          </div>
        ))}
      </div>

      {tab === 'scope' && <ScopeTab project={project} onSaved={load} showToast={showToast} />}
      {tab === 'scans' && <ScansTab project={project} onChanged={load} showToast={showToast} gotoFindings={() => setTab('findings')} />}
      {tab === 'methodology' && <MethodologyTab project={project} onChanged={load} showToast={showToast} gotoFindings={() => setTab('findings')} />}
      {tab === 'findings' && <FindingsTab project={project} onChanged={load} showToast={showToast} />}
      {tab === 'reports' && <ReportsTab project={project} showToast={showToast} />}
    </div>
  )
}
