import React, { useCallback, useEffect, useRef, useState } from 'react'
import { api, PHASES } from '../api'
import { Badge, CopyBtn, Empty, HelpBox, Markdown, SevBadge, Spinner } from './ui'

const ACTIVE = ['pending', 'planning', 'running', 'analyzing']
const STATUS_BADGE = {
  pending: ['mut', 'en cola'], planning: ['warn', 'planificando'], running: ['warn', 'ejecutando'],
  analyzing: ['warn', 'analizando'], completed: ['ok', 'completado'], error: ['err', 'error'],
  awaiting_manual: ['warn', 'esperando resultados'],
}
const STEP_BADGE = {
  pending: ['mut', 'pendiente'], running: ['warn', 'ejecutando'], done: ['ok', 'hecho'],
  manual: ['warn', 'manual'], blocked: ['err', 'bloqueado'], error: ['err', 'error'], skipped: ['mut', 'omitido'],
}

function StepCard({ step, onOutput, onSkip }) {
  const [open, setOpen] = useState(step.status === 'manual' || step.status === 'blocked')
  const [paste, setPaste] = useState('')
  const [saving, setSaving] = useState(false)
  const [kind, label] = STEP_BADGE[step.status] || ['mut', step.status]

  useEffect(() => {
    if (step.status === 'manual' || step.status === 'blocked') setOpen(true)
  }, [step.status])

  const saveOutput = async () => {
    setSaving(true)
    await onOutput(step.id, paste)
    setPaste('')
    setSaving(false)
  }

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

          {step.status === 'blocked' && (
            <div className="alert err">⛔ {step.output}</div>
          )}

          {step.guide && step.status !== 'blocked' && (
            <div className="mt">
              <Markdown text={step.guide} />
            </div>
          )}

          {step.output && step.status !== 'blocked' && (
            <div className="mt">
              <div className="row spread">
                <span className="small muted">Salida {step.exit_code != null ? `(exit ${step.exit_code})` : ''}</span>
                <CopyBtn text={step.output} />
              </div>
              <pre className="code output">{step.output}</pre>
            </div>
          )}

          {step.status === 'running' && <div className="mt"><Spinner /> Ejecutando en el sistema…</div>}

          {(step.status === 'manual' || step.status === 'error') && (
            <div className="mt">
              <label>Resultado manual — pega aquí la salida de tu terminal</label>
              <textarea rows={5} className="mono" value={paste}
                placeholder="Ejecuta el comando en tu Kali/WSL y pega aquí el resultado completo…"
                onChange={(e) => setPaste(e.target.value)} />
              <div className="row mt">
                <button className="btn primary sm" onClick={saveOutput} disabled={!paste.trim() || saving}>
                  {saving ? <Spinner /> : '💾 Guardar resultado'}
                </button>
                <button className="btn sm ghost" onClick={() => onSkip(step.id)}>Omitir paso</button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default function ScansTab({ project, onChanged, showToast, gotoFindings }) {
  const [scans, setScans] = useState([])
  const [selected, setSelected] = useState(null)
  const [objective, setObjective] = useState('')
  const [phases, setPhases] = useState(['recon', 'discovery', 'js', 'scan'])
  const [starting, setStarting] = useState(false)
  const pollRef = useRef(null)

  const loadScans = useCallback(async () => {
    const list = await api.get(`/api/projects/${project.id}/scans`)
    setScans(list)
    return list
  }, [project.id])

  const loadDetail = useCallback(async (sid) => {
    const detail = await api.get(`/api/scans/${sid}`)
    setSelected(detail)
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
      }, 2000)
    }
    return () => clearInterval(pollRef.current)
  }, [selected?.id, selected?.status])

  const start = async () => {
    setStarting(true)
    try {
      const scan = await api.post(`/api/projects/${project.id}/scans`, { objective, phases })
      await loadScans()
      await loadDetail(scan.id)
      showToast('Escaneo lanzado 🤖')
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

  const onOutput = async (stepId, output) => {
    try {
      await api.post(`/api/steps/${stepId}/output`, { output })
      await loadDetail(selected.id)
      showToast('Resultado guardado ✓ — pulsa «Analizar con IA»')
    } catch (e) { showToast(e.message, true) }
  }
  const onSkip = async (stepId) => {
    await api.post(`/api/steps/${stepId}/skip`)
    await loadDetail(selected.id)
  }
  const removeScan = async (sid) => {
    if (!confirm('¿Eliminar este escaneo y sus pasos?')) return
    await api.del(`/api/scans/${sid}`)
    setSelected(null)
    const l = await loadScans()
    if (l[0]) loadDetail(l[0].id)
  }

  const togglePhase = (p) => setPhases(phases.includes(p) ? phases.filter((x) => x !== p) : [...phases, p])
  const manualCount = selected ? selected.steps.filter((s) => s.status === 'manual' && !s.output).length : 0

  return (
    <div>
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
              <strong> ejecuta sola</strong>. Si no, te da el comando para pegarlo en tu terminal y
              traer el resultado.</li>
            <li>Cuando termine, pulsa <strong>🧠 Analizar con IA</strong>: lee las salidas y crea
              las <strong>vulnerabilidades</strong> (pestaña 🐞) con su guía y consejo de envío.</li>
          </ol>
          <p>Cada comando se valida contra el scope: la IA <strong>nunca</strong> toca nada fuera de
            él. Los requisitos de la plataforma (User-Agent, cabeceras, alias) que configures en
            <strong> Ajustes</strong> se aplican aquí automáticamente.</p>
        </HelpBox>
        <HelpBox title="⚠️ Algunos programas NO permiten escaneo automático" tone="warn">
          <p>Muchos programas prohíben herramientas automáticas ruidosas (escáneres, fuzzing
            agresivo, nuclei masivo) o limitan el ritmo de peticiones. <strong>Antes de lanzar</strong>:</p>
          <ol>
            <li>Lee las reglas del programa (pestaña Scope → «Reglas») y su política en la plataforma.</li>
            <li>Si prohíben automatización: desmarca las fases de escaneo agresivo y usa solo
              <strong> recon pasivo</strong> + revisión manual, o ejecuta los pasos tú mismo
              controlando el ritmo.</li>
            <li>Respeta siempre los <em>rate limits</em>; la IA añade <code>-rate-limit</code>/
              <code>-delay</code> cuando puede, pero la responsabilidad final es tuya.</li>
          </ol>
          <p>En caso de duda, lanza solo <strong>Reconocimiento pasivo</strong>: no envía tráfico
            intrusivo al objetivo.</p>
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
                    {manualCount > 0 && <Badge kind="warn">{manualCount} pasos manuales pendientes</Badge>}
                  </div>
                  <div className="row">
                    <button className="btn sm" onClick={analyze} disabled={ACTIVE.includes(selected.status)}>
                      🧠 Analizar con IA
                    </button>
                    <button className="btn sm" onClick={gotoFindings}>🐞 Ver vulnerabilidades</button>
                    <button className="btn sm ghost danger" onClick={() => removeScan(selected.id)}>✕</button>
                  </div>
                </div>
                {selected.summary && <div className="alert ok mt">📋 {selected.summary}</div>}
                {selected.error && <div className="alert err mt">{selected.error}</div>}
                {selected.status === 'awaiting_manual' && (
                  <div className="alert info mt">
                    Ejecuta los pasos manuales en tu Kali/WSL, pega los resultados y pulsa «Analizar con IA».
                  </div>
                )}
              </div>
              {selected.steps.map((st) => (
                <StepCard key={st.id} step={st} onOutput={onOutput} onSkip={onSkip} />
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
