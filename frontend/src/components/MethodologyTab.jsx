import React, { useCallback, useEffect, useState } from 'react'
import { api, DUP_LABEL, HYP_CATEGORIES, HYP_STATUSES } from '../api'
import { Badge, CopyBtn, Empty, HelpBox, Spinner } from './ui'

const PRIORITY_KIND = { high: 'err', medium: 'warn', low: 'mut' }
const PRIORITY_LABEL = { high: 'prioridad alta', medium: 'prioridad media', low: 'prioridad baja' }

function ProgressBar({ done, total }) {
  const pct = total ? Math.round((done / total) * 100) : 0
  return (
    <div className="row grow" style={{ gap: 8 }}>
      <div style={{ flex: 1, height: 6, background: 'var(--bg2)', borderRadius: 4, overflow: 'hidden', border: '1px solid var(--border)' }}>
        <div style={{ width: `${pct}%`, height: '100%', background: 'linear-gradient(90deg,#14b892,#0ea5e9)', transition: 'width .3s' }} />
      </div>
      <span className="small muted mono">{done}/{total}</span>
    </div>
  )
}

function ChecklistItems({ items, onToggle }) {
  return (
    <div>
      {items.map((it, i) => (
        <div key={it.id || i} className="step" style={{ marginBottom: 8, opacity: it.done ? 0.55 : 1 }}>
          <div className="step-body" style={{ borderTop: 'none' }}>
            <div className="row" style={{ alignItems: 'flex-start' }}>
              <input type="checkbox" style={{ width: 'auto', marginTop: 3 }} checked={!!it.done}
                onChange={() => onToggle(i)} />
              <div className="grow">
                <strong style={{ textDecoration: it.done ? 'line-through' : 'none' }}>
                  {it.id ? <span className="mono muted small">{it.id} · </span> : null}{it.title}
                </strong>
                {it.detail && <p className="small muted" style={{ margin: '4px 0' }}>{it.detail}</p>}
                {it.command && (
                  <div>
                    <div className="row spread"><span /><CopyBtn text={it.command} /></div>
                    <pre className="code">{it.command}</pre>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      ))}
    </div>
  )
}

function HypothesisCard({ hyp, onUpdate, onDelete, onConvert, onFocus }) {
  const [open, setOpen] = useState(hyp.priority === 'high')
  const done = hyp.checklist.filter((c) => c.done).length

  const toggle = (i) => {
    const checklist = hyp.checklist.map((c, j) => (j === i ? { ...c, done: !c.done } : c))
    onUpdate(hyp.id, { checklist })
  }

  return (
    <div className="step" id={`hyp-${hyp.id}`}>
      <div className="step-head" onClick={() => setOpen(!open)} onMouseDown={onFocus}>
        <span className="step-title grow">{hyp.title}</span>
        <Badge kind={PRIORITY_KIND[hyp.priority]}>{PRIORITY_LABEL[hyp.priority]}</Badge>
        <Badge kind="platform">{HYP_CATEGORIES[hyp.category] || hyp.category}</Badge>
        <span className="muted">{open ? '▾' : '▸'}</span>
      </div>
      {open && (
        <div className="step-body">
          <div className="row wrap" style={{ marginBottom: 8 }}>
            <span className="mono small">{hyp.asset}</span>
            <Badge kind={hyp.source === 'ai' ? 'ok' : 'mut'}>{hyp.source === 'ai' ? '🧠 triaje IA' : '⚙️ heurístico'}</Badge>
            <span className="grow" />
            <select value={hyp.status} style={{ width: 150, padding: '4px 8px', fontSize: 12 }}
              onChange={(e) => onUpdate(hyp.id, { status: e.target.value })}>
              {HYP_STATUSES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </div>
          {hyp.rationale && <p className="small muted" style={{ marginBottom: 10 }}>💡 {hyp.rationale}</p>}
          <ProgressBar done={done} total={hyp.checklist.length} />
          <div className="mt">
            <ChecklistItems items={hyp.checklist} onToggle={toggle} />
          </div>
          <div className="row mt">
            <button className="btn sm primary" onClick={() => onConvert(hyp)}>
              🐞 Confirmada → convertir en hallazgo
            </button>
            <button className="btn sm ghost danger" onClick={() => onDelete(hyp.id)}>Eliminar</button>
          </div>
        </div>
      )}
    </div>
  )
}

function WstgCard({ cl, onUpdate, onDelete, onFocus }) {
  const [open, setOpen] = useState(false)
  const done = cl.items.filter((i) => i.done).length
  const toggle = (i) => {
    const items = cl.items.map((it, j) => (j === i ? { ...it, done: !it.done } : it))
    onUpdate(cl.id, { items })
  }
  return (
    <div className="step" id={`wstg-${cl.id}`}>
      <div className="step-head" onClick={() => setOpen(!open)} onMouseDown={onFocus}>
        <span className="step-title grow">{cl.title}</span>
        <div style={{ width: 160 }} onClick={(e) => e.stopPropagation()}>
          <ProgressBar done={done} total={cl.items.length} />
        </div>
        <span className="muted">{open ? '▾' : '▸'}</span>
      </div>
      {open && (
        <div className="step-body">
          <ChecklistItems items={cl.items} onToggle={toggle} />
          <div className="row spread mt">
            <span className="small muted">Basado en OWASP WSTG · marca cada prueba al completarla</span>
            <button className="btn sm ghost danger" onClick={() => onDelete(cl.id)}>Eliminar checklist</button>
          </div>
        </div>
      )}
    </div>
  )
}

export default function MethodologyTab({ project, onChanged, showToast, gotoFindings, tourFocus, tourFocusId, onSectionDone, onHypothesisFocus, onChecklistFocus }) {
  const [hyps, setHyps] = useState(null)
  const [checklists, setChecklists] = useState([])
  const [templates, setTemplates] = useState([])
  const [triaging, setTriaging] = useState(false)
  const [tpl, setTpl] = useState('api')
  const [asset, setAsset] = useState('')

  const load = useCallback(async () => {
    setHyps(await api.get(`/api/projects/${project.id}/hypotheses`))
    setChecklists(await api.get(`/api/projects/${project.id}/checklists`))
  }, [project.id])

  useEffect(() => {
    load()
    api.get('/api/wstg/templates').then(setTemplates)
    const first = project.in_scope[0]?.value || ''
    if (first) setAsset('https://' + first.replace('*.', ''))
  }, [load])

  useEffect(() => {
    if (tourFocus === 'methodology') {
      const el = document.getElementById('methodology-section')
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus])

  useEffect(() => {
    if (tourFocus === 'hypothesis') {
      const el = document.getElementById(`hyp-${tourFocusId}`)
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
    if (tourFocus === 'checklist') {
      const el = document.getElementById(`wstg-${tourFocusId}`)
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus, tourFocusId])

  const triage = async () => {
    setTriaging(true)
    try {
      const r = await api.post(`/api/projects/${project.id}/triage`)
      await load()
      showToast(r.created > 0
        ? `${r.created} hipótesis nuevas (${r.source === 'ai' ? 'triaje IA' : 'heurístico'}) 🧭`
        : 'Sin hipótesis nuevas: ya están todas generadas')
      onSectionDone?.()
    } catch (e) { showToast(e.message, true) }
    setTriaging(false)
  }

  const updateHyp = async (id, patch) => {
    try { await api.put(`/api/hypotheses/${id}`, patch); await load() }
    catch (e) { showToast(e.message, true) }
  }
  const deleteHyp = async (id) => {
    if (!confirm('¿Eliminar esta hipótesis?')) return
    await api.del(`/api/hypotheses/${id}`); load()
  }
  const convert = async (hyp) => {
    try {
      await api.post(`/api/hypotheses/${hyp.id}/to-finding`)
      await load(); onChanged()
      showToast('Hallazgo creado como borrador 🐞 — completa severidad, impacto y evidencia')
      gotoFindings()
    } catch (e) { showToast(e.message, true) }
  }

  const createChecklist = async () => {
    try {
      await api.post(`/api/projects/${project.id}/checklists`, { template: tpl, asset })
      await load()
      showToast('Checklist WSTG creada ✓')
      onSectionDone?.()
    } catch (e) { showToast(e.message, true) }
  }
  const updateCl = async (id, patch) => {
    try { await api.put(`/api/checklists/${id}`, patch); await load() }
    catch (e) { showToast(e.message, true) }
  }
  const deleteCl = async (id) => {
    if (!confirm('¿Eliminar esta checklist y su progreso?')) return
    await api.del(`/api/checklists/${id}`); load()
  }

  return (
    <div id="methodology-section">
      <div className="alert info">
        Aquí vive la parte <strong>profesional</strong> del bug bounty: el triaje de superficie convierte lo
        descubierto por el recon en <strong>hipótesis de ataque manual</strong> (IDOR, auth, lógica…), y los
        checklists <strong>OWASP WSTG</strong> te guían prueba a prueba con los comandos exactos.
      </div>

      <HelpBox title="No sé qué hacer en «Metodología» — explícamelo paso a paso">
        <p>Esta pestaña es para la caza <strong>manual</strong> (lo que la IA no puede automatizar y
          donde están los bugs mejor pagados). Trabaja así:</p>
        <ol>
          <li><strong>Lanza antes un escaneo</strong> (pestaña 🤖 Escaneos). Al analizarlo, la IA
            rellena aquí las <strong>Hipótesis de ataque</strong>: ideas concretas de dónde puede
            haber un fallo, ordenadas por probabilidad y pago.</li>
          <li>Abre una hipótesis: trae un <strong>checklist de pasos</strong> con comandos listos.
            Ve marcándolos conforme pruebas. Si confirmas el fallo, pulsa
            <strong> «Convertir en hallazgo»</strong> y pasa a la pestaña 🐞 con su guía de
            reproducción «masticada».</li>
          <li>Si no aparecen hipótesis, pulsa <strong>🧭 Generar / actualizar triaje</strong>.</li>
          <li>Los <strong>Checklists OWASP WSTG</strong> (abajo) son para una revisión sistemática
            por tipo de activo (API, web, móvil…): elige el activo, crea la checklist y sigue las
            pruebas una a una. El progreso se guarda.</li>
        </ol>
        <p><strong>¿Solo quieres que la IA lo haga todo?</strong> Pon el scope, lanza un escaneo con
          todas las fases y analiza: las vulnerabilidades aparecerán en la pestaña 🐞. Esta pestaña
          es el extra manual para subir calidad y cantidad de hallazgos.</p>
      </HelpBox>
      <HelpBox title="⚠️ Si el programa no permite escaneos automáticos" tone="warn">
        <p>Entonces esta pestaña es tu sitio principal: usa las <strong>hipótesis</strong> y los
          <strong> checklists WSTG</strong> para probar <strong>a mano</strong>, con tu navegador y
          Burp, sin lanzar herramientas ruidosas. Cada paso del checklist trae el comando, pero
          puedes ejecutarlo despacio y controlando el ritmo, o reproducirlo manualmente en Burp.</p>
      </HelpBox>

      <div className="card mt">
        <div className="row spread wrap">
          <div>
            <h2 style={{ margin: 0 }}>🧠 Hipótesis de ataque (triaje de superficie)</h2>
            <p className="small muted" style={{ marginTop: 4 }}>
              Se generan automáticamente tras cada escaneo. Invierte tu tiempo manual donde más probable es el bug bien pagado.
            </p>
          </div>
          <button className="btn primary" onClick={triage} disabled={triaging}>
            {triaging ? <><Spinner /> Analizando superficie…</> : '🧭 Generar / actualizar triaje'}
          </button>
        </div>
      </div>

      <div className="mt">
        {!hyps ? <Spinner /> : hyps.length === 0 ? (
          <Empty icon="🧭">
            Sin hipótesis todavía. Lanza un escaneo (el triaje se genera al analizar) o pulsa «Generar triaje».
          </Empty>
        ) : hyps.map((h) => (
          <HypothesisCard key={h.id} hyp={h} onUpdate={updateHyp} onDelete={deleteHyp} onConvert={convert}
            onFocus={() => onHypothesisFocus?.(h.id)} />
        ))}
      </div>

      <div className="card mt2">
        <h2>📋 Checklists OWASP WSTG por tipo de activo</h2>
        <p className="small muted" style={{ marginBottom: 12 }}>
          Elige el tipo de activo que estás probando y crea su checklist con comandos listos para tu terminal.
          El progreso se guarda por proyecto.
        </p>
        <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fill,minmax(240px,1fr))' }}>
          {templates.map((t) => (
            <div key={t.key} className={`check${tpl === t.key ? ' on' : ''}`} onClick={() => setTpl(t.key)}>
              <input type="radio" readOnly checked={tpl === t.key} />
              <div>
                <div className="check-title">{t.icon} {t.title}</div>
                <div className="check-sub">{t.desc}</div>
                <div className="small muted mono" style={{ marginTop: 4 }}>{t.items} pruebas</div>
              </div>
            </div>
          ))}
        </div>
        <div className="row mt">
          <input className="mono grow" value={asset} placeholder="https://app.example.com"
            onChange={(e) => setAsset(e.target.value)} />
          <button className="btn primary" onClick={createChecklist}>＋ Crear checklist</button>
        </div>
      </div>

      <div className="mt">
        {checklists.map((cl) => (
          <WstgCard key={cl.id} cl={cl} onUpdate={updateCl} onDelete={deleteCl}
            onFocus={() => onChecklistFocus?.(cl.id)} />
        ))}
      </div>
    </div>
  )
}
