import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { api } from '../api'
import { Badge, useToast } from '../components/ui'
import ScopeTab from '../components/ScopeTab'
import ScansTab from '../components/ScansTab'
import FindingsTab from '../components/FindingsTab'
import ReportsTab from '../components/ReportsTab'
import MethodologyTab from '../components/MethodologyTab'
import SessionConfig from '../components/SessionConfig'
import PayloadsTab from '../components/PayloadsTab'
import CodeTab from '../components/CodeTab'
import CoverageTab from '../components/CoverageTab'
import TrafficTab from '../components/TrafficTab'

const TABS = [
  ['scope', '🎯 Scope'],
  ['scans', '🤖 Escaneos IA'],
  ['traffic', '🌐 Tráfico'],
  ['methodology', '🧭 Metodología'],
  ['findings', '🐞 Vulnerabilidades'],
  ['code', '🧑‍💻 Código'],
  ['payloads', '🧪 Payloads'],
  ['coverage', '📊 Cobertura'],
  ['reports', '📄 Reportes PDF'],
]

export default function Project() {
  const { id } = useParams()
  const [project, setProject] = useState(null)
  const [tab, setTab] = useState(null)
  const [tour, setTour] = useState(0) // 0 = no iniciado, 1-5 pasos, 6 = terminado
  const [tourFocus, setTourFocus] = useState(null) // sección que el tour pide resaltar
  const [tourFocusId, setTourFocusId] = useState(null) // ID de subsección específica (hipótesis, checklist, hallazgo)
  const STORAGE_KEY = `bugbounty-tour-${id}`

  const loadSavedSteps = () => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY)
      if (raw) return new Set(JSON.parse(raw))
    } catch { /* ignore */ }
    return new Set()
  }

  const saveSteps = (steps) => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify([...steps])) } catch { /* ignore */ }
  }

  const [doneSteps, setDoneSteps] = useState(loadSavedSteps) // pasos del tour marcados como hechos

  useEffect(() => {
    saveSteps(doneSteps)
  }, [doneSteps, STORAGE_KEY])
  const [toast, showToast] = useToast()
  const nav = useNavigate()

  const TOUR_STEPS = [
    {
      section: 'scope',
      title: '1) Define el alcance (scope) del programa',
      what: 'Indica qué dominios/URLs están dentro y cuáles están fuera de alcance. El programa solo buscará y probará objetivos in-scope; todo lo demás queda bloqueado.',
      action: 'Ve a la pestaña 🎯 Scope y rellena los dominios permitidos y excluidos.',
    },
    {
      section: 'scans',
      title: '2) Lanza el reconocimiento automático (solo in-scope)',
      what: 'Ejecuta escaneos (subdominios, puertos, contenido, JS, plantillas de vulnerabilidades). Cada comando se valida contra el scope antes de ejecutarse.',
      action: 'Ve a 🤖 Escaneos IA y lanza una ronda de reconocimiento.',
    },
    {
      section: 'methodology',
      title: '3) Aplica la metodología paso a paso (Burp + dos cuentas)',
      what: 'Para cada activo usa los checklists WSTG (auth, API, subida, pagos, WebSocket, lógica…). Si es web, prepara Burp Suite (listener 127.0.0.1:8080, certificado CA) y, cuando aplique, dos cuentas de prueba.',
      action: 'Ve a 🧭 Metodología y marca los checklists del activo que vas a probar.',
    },
    {
      section: 'findings',
      title: '4) Revisa cada hallazgo: ¿merece enviarse y cuánto podría pagar?',
      what: 'En cada vulnerabilidad verás la tarjeta "¿Merece la pena enviarlo?" (recomendación, prioridad P1-P5 y pago orientativo por plataforma) y la guía "masticada" paso a paso con qué captura tomar.',
      action: 'Ve a 🐞 Vulnerabilidades, abre un hallazgo y genera su guía de reproducción.',
    },
    {
      section: 'reports',
      title: '5) Genera el reporte PDF y envíalo al programa',
      what: 'Selecciona los hallazgos verificados y genera el reporte PDF con evidencias, pasos de reproducción y capturas. Revisa que no incluya datos de terceros antes de enviarlo.',
      action: 'Ve a 📄 Reportes PDF y genera el reporte del programa.',
    },
  ]

  // Detecta automáticamente qué pasos del tour ya están hechos según los datos del proyecto.
  const autoDone = (p) => {
    const d = new Set()
    if (p.in_scope && p.in_scope.length > 0) d.add('scope')
    if (p.scans_count && p.scans_count > 0) d.add('scans')
    if (p.findings_count && p.findings_count > 0) d.add('findings')
    if (p.reports_count && p.reports_count > 0) d.add('reports')
    return d
  }

  const goToSection = (section) => {
    setTab(section)
    setTourFocus(section)
    if (tour === 0) setTour(1)
  }
  const markDone = (section) => setDoneSteps((prev) => new Set([...prev, section]))
  const nextTour = () => setTour((t) => (t >= TOUR_STEPS.length ? 6 : t + 1))
  const finishTour = () => setTour(0)
  const skipTour = () => setTour(0)
  const restartTour = () => { setTour(1); setDoneSteps(new Set()); try { localStorage.removeItem(STORAGE_KEY) } catch { /* ignore */ } }

  const current = TOUR_STEPS[tour - 1]
  const isDone = (section) => doneSteps.has(section)

  const load = useCallback(() => api.get(`/api/projects/${id}`).then((p) => {
    setProject(p)
    // Marca como hechos los pasos que el proyecto ya tiene rellenos.
    setDoneSteps(autoDone(p))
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

  const progress = Math.round((doneSteps.size / TOUR_STEPS.length) * 100)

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
        {tour === 0 && (
          <div className="row wrap">
            <button className="btn sm" onClick={() => setTour(1)}>🧭 Iniciar tour guiado</button>
            {doneSteps.size > 0 && <button className="btn sm ghost" onClick={restartTour}>🔁 Reiniciar tour</button>}
          </div>
        )}
      </div>

      <SessionConfig project={project} showToast={showToast} />

      {tour > 0 && tour <= TOUR_STEPS.length && (
        <div className="card mt" style={{
          background: 'var(--bg2)',
          border: '2px solid var(--accent2)',
          borderRadius: 12,
          padding: 16,
          boxShadow: '0 4px 20px rgba(0,0,0,.35)',
          animation: 'tourFadeIn .3s ease-out',
        }}>
          <div className="row spread" style={{ marginBottom: 10, alignItems: 'center' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <div style={{
                width: 28, height: 28, borderRadius: '50%', background: 'var(--accent2)',
                color: '#000', display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontWeight: 800, fontSize: 14,
              }}>{tour}</div>
              <div>
                <strong style={{ color: 'var(--accent2)' }}>🧭 Tour guiado del proyecto</strong>
                <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>Paso {tour} de {TOUR_STEPS.length}</div>
              </div>
            </div>
            <div className="row wrap" style={{ gap: 6 }}>
              <button className="btn sm ghost" onClick={skipTour}>Saltar tour</button>
              <button className="btn sm danger" onClick={finishTour}>Cerrar tour</button>
            </div>
          </div>
          <div style={{ marginBottom: 10 }}>
            <div className="small muted" style={{ marginBottom: 4 }}>Progreso del tour</div>
            <div style={{
              background: 'var(--panel)', height: 8, borderRadius: 4, overflow: 'hidden',
              border: '1px solid var(--border)',
            }}>
              <div style={{
                background: 'var(--accent2)', width: `${progress}%`, height: '100%', borderRadius: 4,
                transition: 'width .3s ease',
              }} />
            </div>
            <div className="small muted" style={{ marginTop: 4, textAlign: 'right' }}>
              {doneSteps.size} de {TOUR_STEPS.length} pasos hechos
            </div>
          </div>
          <div style={{
            borderLeft: '4px solid var(--accent2)',
            paddingLeft: 12, background: 'rgba(45, 212, 167, .06)', borderRadius: 0, padding: 14,
            marginBottom: 10,
          }}>
            <div className="row spread" style={{ marginBottom: 4, alignItems: 'center' }}>
              <div style={{ fontWeight: 700, color: 'var(--accent2)' }}>{current.title}</div>
              {isDone(current.section) && <span style={{ color: 'var(--ok)' }}>&nbsp;✅ Hecho</span>}
            </div>
            <div className="small muted" style={{ marginBottom: 6 }}>{current.what}</div>
            <div style={{ marginBottom: 8 }}><strong>Qué hacer ahora:</strong> {current.action}</div>
            <div className="row wrap" style={{ gap: 6 }}>
              <button className="btn sm" onClick={() => goToSection(current.section)}>
                Ir a «{current.title.split(') ')[1]}»
              </button>
              {current.section === 'methodology' && project.hyps_count > 0 && (
                <button className="btn sm ghost" onClick={() => {
                  setTab('methodology')
                  setTourFocus('hypothesis')
                  setTourFocusId(project.first_hyp_id || null)
                }}>
                  🧠 Ir a primera hipótesis
                </button>
              )}
              {current.section === 'methodology' && project.checklists_count > 0 && (
                <button className="btn sm ghost" onClick={() => {
                  setTab('methodology')
                  setTourFocus('checklist')
                  setTourFocusId(project.first_checklist_id || null)
                }}>
                  📋 Ir a primera checklist WSTG
                </button>
              )}
              {current.section === 'findings' && project.findings_count > 0 && (
                <button className="btn sm ghost" onClick={() => {
                  setTab('findings')
                  setTourFocus('finding')
                  setTourFocusId(project.first_finding_id || null)
                  setDetail(project.first_finding || null)
                }}>
                  🐞 Ir a primer hallazgo
                </button>
              )}
              <button className="btn sm ghost" onClick={() => markDone(current.section)}>
                {isDone(current.section) ? 'Desmarcar hecho' : 'Marca este paso como hecho'}
              </button>
              {tour < TOUR_STEPS.length && <button className="btn sm" onClick={nextTour}>Siguiente paso →</button>}
              {tour >= TOUR_STEPS.length && <button className="btn sm primary" onClick={finishTour}>Finalizar tour</button>}
            </div>
          </div>
        </div>
      )}

      <div className="tabs">
        {TABS.map(([key, label]) => {
          const isActive = tab === key
          const isTourCurrent = tourFocus === key && tour > 0 && tour <= TOUR_STEPS.length
          const isDoneTab = isDone(key)
          return (
            <div
              key={key}
              className={`tab${isActive ? ' active' : ''}${isTourCurrent ? ' tour-current' : ''}${isDoneTab ? ' tour-done' : ''}`}
              onClick={() => setTab(key)}
              style={{
                borderLeft: isTourCurrent ? '4px solid var(--accent2)' : undefined,
                background: isTourCurrent ? 'rgba(45, 212, 167, .12)' : undefined,
              }}
            >
              {label}
              {key === 'findings' && project.findings_count > 0 ? ` (${project.findings_count})` : ''}
              {isTourCurrent && <span style={{ color: 'var(--accent2)', marginLeft: 6 }}>&nbsp;▶ Aquí</span>}
              {isDoneTab && <span style={{ color: 'var(--ok)', marginLeft: 6 }}>&nbsp;✅</span>}
            </div>
          )
        })}
      </div>

      {tab === 'scope' && <ScopeTab project={project} onSaved={load} showToast={showToast} tourFocus={tourFocus} onSectionDone={() => markDone('scope')} />}
      {tab === 'scans' && <ScansTab project={project} onChanged={load} showToast={showToast} gotoFindings={() => setTab('findings')} gotoTraffic={() => setTab('traffic')} tourFocus={tourFocus} onSectionDone={() => markDone('scans')} />}
      {tab === 'traffic' && <TrafficTab project={project} showToast={showToast} />}
      {tab === 'methodology' && <MethodologyTab project={project} onChanged={load} showToast={showToast} gotoFindings={() => setTab('findings')} tourFocus={tourFocus} tourFocusId={tourFocusId} onSectionDone={() => markDone('methodology')} onHypothesisFocus={(id) => { setTab('methodology'); setTourFocus('hypothesis'); setTourFocusId(id) }} onChecklistFocus={(id) => { setTab('methodology'); setTourFocus('checklist'); setTourFocusId(id) }} />}
      {tab === 'findings' && <FindingsTab project={project} onChanged={load} showToast={showToast} tourFocus={tourFocus} tourFocusId={tourFocusId} onSectionDone={() => markDone('findings')} onFindingFocus={(id) => { setTab('findings'); setTourFocus('finding'); setTourFocusId(id) }} />}
      {tab === 'code' && <CodeTab project={project} onChanged={load} showToast={showToast} />}
      {tab === 'payloads' && <PayloadsTab tourFocus={tourFocus} />}
      {tab === 'coverage' && <CoverageTab project={project} tourFocus={tourFocus} />}
      {tab === 'reports' && <ReportsTab project={project} showToast={showToast} tourFocus={tourFocus} onSectionDone={() => markDone('reports')} />}
    </div>
  )
}
