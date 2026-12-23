import React, { useCallback, useEffect, useRef, useState } from 'react'
import { api, PHASES, tasksLabel } from '../api'
import { Badge, CopyBtn, Empty, HelpBox, Spinner } from './ui'
import TaskWindow, { isTask } from './TaskWindow'
import BrowserPanel from './BrowserPanel'
import AccountsCard from './AccountsCard'

const ACTIVE = ['pending', 'planning', 'running', 'analyzing', 'browsing']
const STATUS_BADGE = {
  pending: ['mut', 'en cola'], planning: ['warn', 'planificando'], running: ['warn', 'ejecutando'],
  analyzing: ['warn', 'analizando'], browsing: ['warn', 'navegando'], completed: ['ok', 'completado'], error: ['err', 'error'],
  awaiting_manual: ['warn', 'esperando resultados'], cancelled: ['mut', 'parado'],
  interrupted: ['err', 'interrumpido'],
}
const STEP_BADGE = {
  pending: ['mut', 'pendiente'], running: ['warn', 'ejecutando'], done: ['ok', 'hecho'],
  manual: ['warn', 'manual'], blocked: ['err', 'bloqueado'], error: ['err', 'error'], skipped: ['mut', 'omitido'],
  needs_input: ['warn', 'falta un dato'], partial: ['warn', 'parcial'], cancelled: ['mut', 'cancelado'],
  interrupted: ['mut', 'interrumpido'],
}

function StepCard({ step, onTask }) {
  const [open, setOpen] = useState(false)
  const [kind, label] = STEP_BADGE[step.status] || ['mut', step.status]
  const blocked = step.status === 'blocked'

  return (
    <div className="step">
      <div className="step-head" onClick={() => setOpen(!open)}>
        <span className="muted small mono">{String(step.idx + 1).padStart(2, '0')}</span>
        <span className="step-title grow">{step.title}</span>
        <Badge kind="mut">{step.phase}</Badge>
        <Badge kind={kind}>{step.status === 'running' ? <span className="pulse">{label}</span> : label}</Badge>
        <span className="muted">{open ? '▾' : '▸'}</span>
      </div>
      {open && (
        <div className="step-body">
          {step.purpose && <p className="small muted" style={{ marginBottom: 8 }}>💡 {step.purpose}</p>}
          <div className="row spread">
            <span className="small muted">Comando</span>
            <CopyBtn text={step.command} />
          </div>
          <pre className="code">{step.command}</pre>

          {blocked && (
            <div className="alert err">⛔ {step.reason || step.output} No tienes que hacer nada: la app no lo ejecuta.</div>
          )}
          {!blocked && step.reason && <div className="alert warn">{step.reason}</div>}

          {isTask(step) && (
            <button className="btn primary sm" onClick={onTask}>✋ Ver qué tengo que hacer</button>
          )}

          {step.output && !blocked && (
            <div className="mt">
              <div className="row spread">
                <span className="small muted">Salida {step.exit_code != null ? `(exit ${step.exit_code})` : ''}</span>
                <CopyBtn text={step.output} />
              </div>
              <pre className="code output">{step.output}</pre>
            </div>
          )}

          {step.status === 'running' && <div className="mt"><Spinner /> Ejecutando en el sistema…</div>}

        </div>
      )}
    </div>
  )
}

export default function ScansTab({ project, onChanged, showToast, gotoFindings, gotoTraffic, tourFocus, onSectionDone }) {
  const [scans, setScans] = useState([])
  const [selected, setSelected] = useState(null)
  const [browser, setBrowser] = useState(null)
  const [objective, setObjective] = useState('')
  const [phases, setPhases] = useState(['recon', 'discovery', 'js', 'scan'])
  const [starting, setStarting] = useState(false)
  const [stopping, setStopping] = useState(false)
  const [jsBusy, setJsBusy] = useState(false)
  const [jsResult, setJsResult] = useState(null)
  const [windowOpen, setWindowOpen] = useState(false)
  const [notify, setNotify] = useState(() => window.Notification?.permission)
  const pollRef = useRef(null)
  const seenTasks = useRef(new Set())

  useEffect(() => {
    if (tourFocus === 'scans') {
      const el = document.getElementById('scans-section')
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus])

  const loadScans = useCallback(async () => {
    const list = await api.get(`/api/projects/${project.id}/scans`)
    setScans(list)
    return list
  }, [project.id])

  const loadDetail = useCallback(async (sid) => {
    const [detail, browserSession] = await Promise.all([
      api.get(`/api/scans/${sid}`),
      api.get(`/api/scans/${sid}/browser`).catch(() => null),
    ])
    setSelected(detail)
    setBrowser(browserSession)
    return detail
  }, [])

  useEffect(() => { loadScans().then((l) => l[0] && loadDetail(l[0].id)) }, [loadScans, loadDetail])

  // Poll while the selected scan is active
  useEffect(() => {
    clearInterval(pollRef.current)
    if (selected && ACTIVE.includes(selected.status)) {
      pollRef.current = setInterval(async () => {
        const d = await loadDetail(selected.id)
        if (!ACTIVE.includes(d.status)) {
          clearInterval(pollRef.current)
          loadScans()
          onChanged()
        }
      }, selected.status === 'browsing' ? 1200 : 2000)
    }
    return () => clearInterval(pollRef.current)
  }, [selected?.id, selected?.status])

  const active = selected && ACTIVE.includes(selected.status)
  const tasks = selected ? selected.steps.filter(isTask) : []
  const permissions = browser?.permissions || []
  // Steps that need the same missing data are a single task.
  const taskCount = tasks.filter((t) => t.status === 'manual').length
    + (tasks.some((t) => t.status === 'needs_input') ? 1 : 0) + permissions.length
  const isLatest = selected && scans[0]?.id === selected.id
  const blockedCount = selected ? selected.steps.filter((s) => s.status === 'blocked').length : 0

  // Open the window by itself when something new needs the person.
  useEffect(() => {
    if (!isLatest) return
    const items = [...tasks.map((t) => `${t.id}-${t.status}`), ...permissions.map((p) => `perm-${p.id}`)]
    const fresh = items.filter((k) => !seenTasks.current.has(k))
    if (!fresh.length) return
    fresh.forEach((k) => seenTasks.current.add(k))
    // Once closed, later tasks of the same scan only update the banner.
    if (seenTasks.current.has(selected.id)) return
    seenTasks.current.add(selected.id)
    setWindowOpen(true)
    if (document.hidden && window.Notification?.permission === 'granted') {
      new Notification('BugBounty AI — te toca a ti', { body: `${project.name}: ${tasksLabel(taskCount)}`, tag: selected.id })
    }
  }, [selected, isLatest, browser])

  useEffect(() => {
    const base = document.title.replace(/^\(\d+\) /, '')
    document.title = isLatest && taskCount > 0 ? `(${taskCount}) ${base}` : base
    return () => { document.title = base }
  }, [taskCount, isLatest])

  const closeWindow = useCallback(() => setWindowOpen(false), [])

  const refresh = async () => {
    await loadDetail(selected.id)
    await loadScans()
    onChanged()
  }

  const stop = async () => {
    setStopping(true)
    try {
      setSelected(await api.post(`/api/scans/${selected.id}/stop`))
      showToast('Escaneo parado')
    } catch (e) { showToast(e.message, true) }
    await loadScans()
    onChanged()
    setStopping(false)
  }

  const start = async () => {
    setStarting(true)
    try {
      const scan = await api.post(`/api/projects/${project.id}/scans`, { objective, phases })
      await loadScans()
      await loadDetail(scan.id)
      showToast('Escaneo lanzado 🤖')
      onSectionDone?.()
    } catch (e) { showToast(e.message, true) }
    setStarting(false)
  }

  const analyze = async () => {
    try {
      await api.post(`/api/scans/${selected.id}/analyze`)
      await loadDetail(selected.id)
      showToast('Análisis IA en curso…')
    } catch (e) { showToast(e.message, true) }
  }

  const analyzeJs = async () => {
    setJsBusy(true)
    try {
      const res = await api.post(`/api/scans/${selected.id}/parse-js`)
      setJsResult(res)
      showToast(`Análisis JS: ${(res.endpoints || []).length} endpoints, ${(res.sourcemaps || []).length} source maps, ${(res.configs || []).length} configs`)
      onChanged?.()
    } catch (e) { showToast(e.message, true) }
    setJsBusy(false)
  }

  const removeScan = async (sid) => {
    if (!confirm(active && sid === selected.id
      ? 'Este escaneo está en marcha. ¿Pararlo y eliminarlo con sus pasos?' : '¿Eliminar este escaneo y sus pasos?')) return
    await api.del(`/api/scans/${sid}`)
    setSelected(null)
    const l = await loadScans()
    if (l[0]) loadDetail(l[0].id)
    onChanged()
  }

  const togglePhase = (p) => setPhases(phases.includes(p) ? phases.filter((x) => x !== p) : [...phases, p])

  return (
    <div id="scans-section">
      <AccountsCard project={project} showToast={showToast} />
      <div className="card">
        <h2>🚀 Nuevo escaneo con IA</h2>
        <HelpBox title="¿Qué es «Escaneos IA» y qué hago aquí?">
          <p>Esta pestaña es el <strong>piloto automático</strong>: tú defines el scope en la
            pestaña <strong>Scope</strong> y la IA hace el resto hasta encontrar vulnerabilidades.
            El flujo es:</p>
          <ol>
            <li><strong>Elige las fases</strong> (recon, superficie web, JS, escaneo de vulns…) y,
              si quieres, escribe un objetivo (p. ej. «céntrate en IDOR de la API»).</li>
            <li>Pulsa <strong>🤖 Lanzar escaneo</strong>. La IA genera un <strong>plan</strong> de
              comandos dentro del scope y, si las herramientas están instaladas (Kali), los
              <strong> ejecuta sola</strong>. Puedes pararla cuando quieras con <strong>⏹ Parar escaneo</strong>.</li>
            <li>Si necesita algo de ti, se abre la ventana <strong>✋ Te toca a ti</strong>: te explica
              por qué, qué hacer y dónde pegar el resultado. El escaneo sigue mientras tanto.</li>
            <li>Al terminar, la app analiza las salidas y crea las <strong>vulnerabilidades</strong>
              (pestaña 🐞). Si después envías resultados a mano, pulsa <strong>🧠 Analizar con IA</strong>.</li>
          </ol>
          <p>Justo antes de ejecutar cada comando, la app comprueba sus objetivos y sus opciones, y añade
            las cabeceras de la plataforma y el límite de velocidad. Lo que está fuera del scope se
            bloquea y lo que no puede limitar te lo pasa a ti. Las tareas que ejecutas tú en tu
            terminal no las controla la app.</p>
        </HelpBox>
        <HelpBox title="⚠️ Algunos programas NO permiten escaneo automático" tone="warn">
          <p>Muchos programas prohíben herramientas automáticas ruidosas (escáneres, fuzzing
            agresivo, nuclei masivo) o limitan el ritmo de peticiones. <strong>Antes de lanzar</strong>:</p>
          <ol>
            <li>Lee las reglas del programa (pestaña Scope → «Reglas») y su política en la plataforma.</li>
            <li>Si prohíben automatización: desmarca las fases de escaneo agresivo y usa solo
              <strong> recon pasivo</strong> + revisión manual, o ejecuta los pasos tú mismo
              controlando el ritmo.</li>
            <li>Pon en Scope el <strong>máximo de peticiones por segundo</strong> que permita el
              programa. La app lo aplica siempre, pero la responsabilidad final es tuya.</li>
          </ol>
          <p>En caso de duda, lanza solo <strong>Reconocimiento pasivo</strong>: casi todo son consultas a
            fuentes públicas, más unas pocas peticiones normales a la web (whatweb y wafw00f).</p>
        </HelpBox>
        <label>Objetivo / instrucciones para la IA (opcional)</label>
        <textarea rows={2} value={objective}
          placeholder="Ej.: Céntrate en el panel de administración y en posibles IDOR en la API. Evita escaneos ruidosos."
          onChange={(e) => setObjective(e.target.value)} />
        <label>Fases</label>
        <div className="row wrap" style={{ gap: 10 }}>
          {PHASES.map(([id, title, sub]) => (
            <div key={id} className={`check grow${phases.includes(id) ? ' on' : ''}`} onClick={() => togglePhase(id)}>
              <input type="checkbox" readOnly checked={phases.includes(id)} />
              <div><div className="check-title">{title}</div><div className="check-sub">{sub}</div></div>
            </div>
          ))}
        </div>
        {phases.includes('browser') && (
          <div className="alert warn mt">
            <strong>🌐 Navegador autónomo.</strong> La IA abrirá un navegador y probará la web, pidiéndote
            permiso antes de registrarse, enviar formularios o modificar datos. Requiere instalarlo en
            <strong> Ajustes</strong>. Úsalo solo si el programa permite automatización; con una IA en la nube,
            el contenido de las páginas sale de tu equipo. Define las <strong>cuentas de prueba</strong> arriba.
          </div>
        )}
        <div className="mt">
          <button className="btn primary" onClick={start} disabled={starting || phases.length === 0}>
            {starting ? <Spinner /> : '🤖 Lanzar escaneo'}
          </button>
        </div>
      </div>

      {scans.length === 0 ? (
        <div className="mt"><Empty icon="🤖">Aún no hay escaneos. Define el scope y lanza el primero.</Empty></div>
      ) : (
        <div className="mt2" style={{ display: 'grid', gridTemplateColumns: '270px 1fr', gap: 16, alignItems: 'start' }}>
          <div>
            {scans.map((sc) => {
              const [kind, label] = STATUS_BADGE[sc.status] || ['mut', sc.status]
              return (
                <div key={sc.id} className={`card hoverable${selected?.id === sc.id ? '' : ''}`}
                  style={{ marginBottom: 10, borderColor: selected?.id === sc.id ? 'var(--accent)' : undefined, padding: 13 }}
                  onClick={() => loadDetail(sc.id)}>
                  <div className="row spread">
                    <span className="small mono muted">{sc.created_at?.slice(0, 16).replace('T', ' ')}</span>
                    <Badge kind={kind}>{ACTIVE.includes(sc.status) ? <span className="pulse">{label}</span> : label}</Badge>
                  </div>
                  <div className="small mt" style={{ marginTop: 6 }}>
                    {sc.steps_count} pasos · {sc.plan_source === 'ai' ? '🧠 plan IA' : '📋 metodología integrada'}
                  </div>
                </div>
              )
            })}
          </div>

          {selected && (
            <div>
              <div className="card" style={{ marginBottom: 14 }}>
                <div className="row spread wrap">
                  <div className="row">
                    <Badge kind={(STATUS_BADGE[selected.status] || ['mut'])[0]}>{(STATUS_BADGE[selected.status] || ['', selected.status])[1]}</Badge>
                    <Badge kind="mut">{selected.plan_source === 'ai' ? '🧠 Plan generado por IA' : '📋 Metodología integrada'}</Badge>
                    {blockedCount > 0 && <Badge kind="err">{blockedCount} fuera del scope</Badge>}
                  </div>
                  <div className="row">
                    {active && (
                      <button className="btn sm danger" onClick={stop} disabled={stopping}>
                        {stopping ? <><Spinner /> Parando…</> : '⏹ Parar escaneo'}
                      </button>
                    )}
                    <button className="btn sm" onClick={analyze} disabled={active}>
                      🧠 Analizar con IA
                    </button>
                    <button className="btn sm" onClick={analyzeJs} disabled={jsBusy || active}>
                      {jsBusy ? <><Spinner /> Analizando JS…</> : '🔎 Analizar JS'}
                    </button>
                    <button className="btn sm" onClick={gotoFindings}>🐞 Ver vulnerabilidades</button>
                    <button className="btn sm ghost danger" onClick={() => removeScan(selected.id)}>✕</button>
                  </div>
                </div>
                {selected.summary && <div className="alert ok mt">📋 {selected.summary}</div>}
                {selected.error && <div className="alert err mt">{selected.error}</div>}
                {jsResult && (
                  <div className="alert info mt">
                    <div className="row spread wrap">
                      <strong>🔎 Análisis JS</strong>
                      <button className="btn sm ghost" onClick={() => setJsResult(null)}>Ocultar</button>
                    </div>
                    <div className="small" style={{ marginTop: 4 }}>
                      <strong>Endpoints ({jsResult.endpoints?.length || 0}):</strong>{' '}
                      {(jsResult.endpoints || []).join(', ') || 'ninguno'}
                    </div>
                    {(jsResult.sourcemaps || []).length > 0 && (
                      <div className="small" style={{ marginTop: 4 }}>
                        <strong>Source maps expuestos:</strong>{' '}
                        {jsResult.sourcemaps.map((s) => s.url).join(', ')}
                      </div>
                    )}
                    {(jsResult.configs || []).length > 0 && (
                      <div className="small" style={{ marginTop: 4 }}>
                        <strong>Configs accesibles:</strong>{' '}
                        {jsResult.configs.map((c) => c.path).join(', ')}
                      </div>
                    )}
                    {(jsResult.secrets || []).length > 0 && (
                      <div className="small" style={{ marginTop: 4 }}>
                        <strong>Posibles secretos:</strong>{' '}
                        {jsResult.secrets.map((s) => s.type).join(', ')}
                      </div>
                    )}
                    {jsResult.hypotheses_created > 0 && (
                      <div className="small" style={{ marginTop: 4 }}>
                        Se crearon {jsResult.hypotheses_created} hipótesis en 🧭 Metodología.
                      </div>
                    )}
                  </div>
                )}
                {taskCount > 0 && (
                  <div className="alert warn mt">
                    <div className="row spread wrap">
                      <strong>✋ {tasksLabel(taskCount)}</strong>
                      <div className="row">
                        {notify === 'default' && (
                          <button className="btn sm ghost"
                            onClick={() => Notification.requestPermission().then(setNotify)}>
                            🔔 Avisarme si estoy en otra pestaña
                          </button>
                        )}
                        <button className="btn sm primary" onClick={() => setWindowOpen(true)}>Ver qué tengo que hacer</button>
                      </div>
                    </div>
                  </div>
                )}
                {selected.status === 'awaiting_manual' && taskCount === 0 && (
                  <div className="alert info mt">
                    Ya no te queda nada pendiente. Pulsa «Analizar con IA» para evaluar lo que has enviado.
                  </div>
                )}
              </div>
              {browser && browser.status !== 'skipped' && (
                <BrowserPanel session={browser} onChanged={refresh} showToast={showToast} gotoTraffic={gotoTraffic} />
              )}
              {selected.steps.map((st) => (
                <StepCard key={st.id} step={st} onTask={() => setWindowOpen(true)} />
              ))}
            </div>
          )}
        </div>
      )}

      {windowOpen && taskCount > 0 && (
        <TaskWindow scanId={selected.id} tasks={tasks} permissions={permissions}
          onClose={closeWindow} onDone={refresh} showToast={showToast} />
      )}
    </div>
  )
}
