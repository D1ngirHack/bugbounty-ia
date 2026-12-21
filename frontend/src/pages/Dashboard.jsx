import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, PLATFORMS, tasksLabel } from '../api'
import { Badge, Empty, Modal, useToast } from '../components/ui'

const EMPTY_FORM = {
  name: '', platform: 'hackerone', program_url: '', description: '',
  report_language: 'en', in_scope: [], out_scope: [], rules: '',
}

export default function Dashboard() {
  const [projects, setProjects] = useState(null)
  const [showNew, setShowNew] = useState(false)
  const [form, setForm] = useState(EMPTY_FORM)
  const [saving, setSaving] = useState(false)
  const [toast, showToast] = useToast()
  const nav = useNavigate()

  const load = () => api.get('/api/projects').then(setProjects).catch((e) => showToast(e.message, true))
  useEffect(() => { load() }, [])

  const create = async () => {
    if (!form.name.trim()) return showToast('Ponle un nombre al proyecto', true)
    setSaving(true)
    try {
      const p = await api.post('/api/projects', form)
      setShowNew(false)
      setForm(EMPTY_FORM)
      nav(`/project/${p.id}`)
    } catch (e) { showToast(e.message, true) }
    setSaving(false)
  }

  return (
    <div>
      {toast}
      <div className="row spread">
        <div>
          <h1>Proyectos</h1>
          <div className="page-sub">Un proyecto por programa de bug bounty. Todo organizado: scope, escaneos, hallazgos y reportes.</div>
        </div>
        <button className="btn primary" onClick={() => setShowNew(true)}>＋ Nuevo proyecto</button>
      </div>

      {!projects ? <div className="mt"><span className="spinner" /> Cargando…</div> : projects.length === 0 ? (
        <Empty icon="🎯">
          <h3>Aún no tienes proyectos</h3>
          <p>Crea tu primer proyecto para un programa de HackerOne, Bugcrowd, Intigriti…</p>
          <button className="btn primary mt" onClick={() => setShowNew(true)}>Crear proyecto</button>
        </Empty>
      ) : (
        <div className="grid cards">
          {projects.map((p) => (
            <div key={p.id} className="card hoverable" onClick={() => nav(`/project/${p.id}`)}>
              <div className="row spread">
                <div className="card-title">{p.name}</div>
                <Badge kind="platform">{p.platform}</Badge>
              </div>
              <div className="card-meta">{p.description || 'Sin descripción'}</div>
              <div className="row mt" style={{ gap: 18 }}>
                <span className="small muted">🎯 {p.in_scope.length} activos in-scope</span>
                <span className="small muted">🐞 {p.findings_count} hallazgos</span>
                <span className="small muted">🤖 {p.scans_count} escaneos</span>
              </div>
              {p.tasks_count > 0 && (
                <div className="mt" style={{ marginTop: 10 }}>
                  <Badge kind="warn">✋ {tasksLabel(p.tasks_count)}</Badge>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {showNew && (
        <Modal title="Nuevo proyecto de bug bounty" onClose={() => setShowNew(false)}>
          <label>Nombre del programa *</label>
          <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
            placeholder="Ej.: Acme Corp — HackerOne" autoFocus />
          <div className="row" style={{ gap: 12 }}>
            <div className="grow">
              <label>Plataforma</label>
              <select value={form.platform} onChange={(e) => setForm({ ...form, platform: e.target.value })}>
                {PLATFORMS.map((pl) => <option key={pl} value={pl}>{pl}</option>)}
              </select>
            </div>
            <div className="grow">
              <label>Idioma del reporte PDF</label>
              <select value={form.report_language} onChange={(e) => setForm({ ...form, report_language: e.target.value })}>
                <option value="en">Inglés (recomendado para triage)</option>
                <option value="es">Español</option>
              </select>
            </div>
          </div>
          <label>URL del programa</label>
          <input value={form.program_url} onChange={(e) => setForm({ ...form, program_url: e.target.value })}
            placeholder="https://hackerone.com/acme" />
          <label>Descripción / notas</label>
          <textarea value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })}
            placeholder="Qué tipo de activos tiene, recompensas, foco del programa…" />
          <div className="alert info mt">
            El siguiente paso será definir el <strong>scope</strong> (dominios incluidos y excluidos).
            La app no lanza sola ningún comando contra activos que no estén en él.
          </div>
          <div className="row spread mt">
            <button className="btn ghost" onClick={() => setShowNew(false)}>Cancelar</button>
            <button className="btn primary" onClick={create} disabled={saving}>
              {saving ? <span className="spinner" /> : 'Crear proyecto →'}
            </button>
          </div>
        </Modal>
      )}
    </div>
  )
}
