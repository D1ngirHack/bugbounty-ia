import React, { useCallback, useEffect, useState } from 'react'
import { api, DUP_LABEL, FINDING_STATUSES, SEVERITIES } from '../api'
import { Badge, BurpPrimer, CopyBtn, Empty, Markdown, Modal, SevBadge, Spinner } from './ui'
import CvssCalc from './CvssCalc'
import SuggestedPayloads from './SuggestedPayloads'
import EvidenceCard from './EvidenceCard'

const EMPTY = {
  title: '', severity: 'medium', cvss: '', cvss_vector: '', cwe: '', asset: '', vuln_type: '',
  description: '', impact: '', remediation: '', reproduction: [], guide: '', evidence: '',
  screenshots: [], status: 'draft',
}

export function defaultCaptureHint(finding, step, index) {
  const asset = finding.asset || 'el activo afectado'
  const title = (step && step.title) || `paso ${index + 1}`
  if (step && step.command) {
    return `Captura de la terminal con el comando visible y la salida que demuestra «${title}» (incluye la URL/${asset} en pantalla). Si el fallo se ve en el navegador, captura también la barra de direcciones con el payload y la respuesta/resultado visible.`
  }
  return `Captura de pantalla de «${asset}» durante «${title}»: debe verse la URL completa, la entrada o payload usado y el resultado que confirma el fallo (sin datos personales de terceros). Si usas DevTools, incluye la petición y la respuesta.`
}

const WORTHY = {
  yes: ['ok', '✅ Sí, envíalo'],
  maybe: ['warn', '🤔 Revísalo antes'],
  no: ['err', '🚫 No lo envíes'],
}

function money(n, currency = 'USD') {
  if (n == null || n === '') return '—'
  try {
    return new Intl.NumberFormat('es-ES', {
      style: 'currency', currency, maximumFractionDigits: 0,
    }).format(n)
  } catch {
    return `${n} ${currency}`
  }
}

function SubmitBadge({ f }) {
  if (!f.report_worthy) return <span className="muted">—</span>
  const [kind, label] = WORTHY[f.report_worthy] || ['mut', f.report_worthy]
  return <Badge kind={kind}>{label}{f.priority ? ` · ${f.priority}` : ''}</Badge>
}

function SubmitCard({ f, onUpdated, showToast }) {
  const [busy, setBusy] = useState(false)
  const check = async () => {
    setBusy(true)
    try {
      const updated = await api.post(`/api/findings/${f.id}/submit-check`)
      onUpdated(updated)
      showToast('Evaluación de envío y pago actualizada ✓')
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }
  if (!f.report_worthy) return null
  const [kind, label] = WORTHY[f.report_worthy] || ['mut', f.report_worthy]
  const rows = Array.isArray(f.payout_table) ? f.payout_table : []
  const isVdp = f.program_type === 'vdp'
  const cur = f.payout_currency || 'USD'
  return (
    <div className="card mt" style={{ background: 'var(--bg2)' }}>
      <div className="row spread wrap">
        <h3 style={{ margin: 0 }}>💰 ¿Merece la pena enviarlo?</h3>
        <button className="btn sm" onClick={check} disabled={busy}>
          {busy ? <><Spinner /> Evaluando…</> : '🧠 Reevaluar con IA'}
        </button>
      </div>
      <div className="row wrap" style={{ gap: 8, margin: '10px 0' }}>
        <Badge kind={kind}>{label}</Badge>
        {f.priority && <Badge kind="platform">Prioridad {f.priority}</Badge>}
        {isVdp
          ? <Badge kind="mut">VDP · sin recompensa económica</Badge>
          : <Badge kind="mut">
              {f.payout_min === f.payout_max
                ? money(f.payout_min, cur)
                : `${money(f.payout_min, cur)} – ${money(f.payout_max, cur)}`}
            </Badge>}
        {f.asset_scope === 'out' && <Badge kind="err">⚠️ Fuera de scope</Badge>}
        {f.asset_scope === 'in' && <Badge kind="ok">Dentro del scope</Badge>}
      </div>
      {f.payout_notes && (
        <div className="small" style={{ whiteSpace: 'pre-line', lineHeight: 1.5 }}>{f.payout_notes}</div>
      )}
      {rows.length > 0 && (
        <>
          <h4 style={{ margin: '12px 0 4px' }}>
            Pago orientativo por prioridad {isVdp ? '(VDP sin recompensa)' : ''}
          </h4>
          <table className="payout-table">
            <thead>
              <tr><th>Prioridad</th><th>Qué suele ser</th><th>Pago orientativo</th></tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.priority} className={r.priority === f.priority ? 'current' : ''}>
                  <td><strong>{r.priority}</strong></td>
                  <td>{r.label}</td>
                  <td>
                    {!r.max && !r.min
                      ? 'Sin recompensa'
                      : `${money(r.min, r.currency || cur)} – ${money(r.max, r.currency || cur)}`}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="small muted" style={{ margin: '6px 0 0' }}>
            Estimación orientativa basada en rangos públicos habituales; el pago real depende del
            programa, la política de recompensas y el impacto demostrado (en programas privados o
            de alta criticidad puede ser mayor). Un duplicado o un informativo no se pagan.
          </p>
        </>
      )}
    </div>
  )
}

function ShotCard({ finding, shot, steps, onUpdated, showToast }) {
  const [caption, setCaption] = useState(shot.caption || '')
  const [step, setStep] = useState(shot.step ? String(shot.step) : '')
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    setCaption(shot.caption || '')
    setStep(shot.step ? String(shot.step) : '')
  }, [shot.id, shot.caption, shot.step])

  const save = async () => {
    setSaving(true)
    try {
      const updated = await api.put(`/api/findings/${finding.id}/screenshots/${shot.id}`,
        { caption, step: step ? parseInt(step, 10) : null })
      onUpdated(updated)
      showToast('Pie de foto guardado ✓')
    } catch (e) { showToast(e.message, true) }
    setSaving(false)
  }

  const remove = async () => {
    if (!confirm('¿Eliminar esta captura de pantalla?')) return
    try {
      const updated = await api.del(`/api/findings/${finding.id}/screenshots/${shot.id}`)
      onUpdated(updated)
      showToast('Captura eliminada')
    } catch (e) { showToast(e.message, true) }
  }

  const stepOptions = Array.from(new Set([...Array(steps).keys()].map((n) => n + 1),
    ...(shot.step ? [shot.step] : []))).sort((a, b) => a - b)

  return (
    <div className="shot-card">
      <a href={shot.url} target="_blank" rel="noreferrer" title="Abrir a tamaño completo">
        <img className="shot-img" src={shot.url} alt={shot.caption || 'Captura de evidencia'} />
      </a>
      <div className="small muted" style={{ margin: '6px 0' }}>
        {shot.width}×{shot.height} · {(shot.size / 1024).toFixed(0)} KB
      </div>
      <input value={caption} placeholder="Pie de foto: qué demuestra esta captura"
        onChange={(e) => setCaption(e.target.value)} />
      <div className="row" style={{ gap: 6, marginTop: 6 }}>
        <select value={step} onChange={(e) => setStep(e.target.value)} style={{ width: 150 }}>
          <option value="">Sin paso asociado</option>
          {stepOptions.map((n) => <option key={n} value={String(n)}>Paso {n}</option>)}
        </select>
        <button className="btn sm" onClick={save} disabled={saving}>
          {saving ? <Spinner /> : '💾 Guardar pie'}
        </button>
        <button className="btn sm ghost danger" onClick={remove}>✕</button>
      </div>
    </div>
  )
}

function ScreenshotManager({ finding, onUpdated, showToast }) {
  const [busy, setBusy] = useState(false)
  const shots = finding.screenshots || []
  const steps = (finding.reproduction || []).length

  const upload = async (fileList) => {
    const files = [...(fileList || [])]
    if (!files.length) return
    setBusy(true)
    try {
      let latest = finding
      let uploaded = 0
      for (const file of files) {
        if (file.size > 10 * 1024 * 1024) {
          showToast(`${file.name}: supera los 10 MB`, true)
          continue
        }
        const fd = new FormData()
        fd.append('file', file)
        latest = await api.upload(`/api/findings/${finding.id}/screenshots`, fd)
        uploaded += 1
      }
      if (uploaded) {
        onUpdated(latest)
        showToast(`${uploaded} captura(s) añadida(s) ✓ — escribe su pie de foto y asígnalas a un paso`)
      }
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }

  return (
    <div className="card mt" style={{ background: 'var(--bg2)' }}>
      <div className="row spread wrap">
        <h3 style={{ margin: 0 }}>📸 Evidencia visual — capturas de pantalla</h3>
        <label className="btn sm" style={{ margin: 0, textTransform: 'none', letterSpacing: 0, cursor: 'pointer' }}>
          {busy ? <><Spinner /> Subiendo…</> : '＋ Subir capturas'}
          <input type="file" accept="image/png,image/jpeg,image/webp" multiple disabled={busy}
            style={{ display: 'none' }}
            onChange={(e) => { upload(e.target.files); e.target.value = '' }} />
        </label>
      </div>
      <p className="small muted" style={{ margin: '6px 0 10px' }}>
        Sube las capturas que pide la guía de reproducción (PNG, JPG o WEBP, máx. 10 MB). Se
        incrustarán en el reporte PDF con su pie de foto y el paso asociado.
      </p>
      {shots.length === 0 ? (
        <p className="small muted">Todavía no hay capturas. Sigue los pasos de la guía: cada uno indica
          exactamente qué captura debes tomar.</p>
      ) : (
        <div className="shot-grid">
          {shots.map((shot) => (
            <ShotCard key={shot.id} finding={finding} shot={shot} steps={steps}
              onUpdated={onUpdated} showToast={showToast} />
          ))}
        </div>
      )}
    </div>
  )
}

function DupBadge({ f }) {
  if (!f.dup_risk) return <span className="muted">—</span>
  const [kind, label] = DUP_LABEL[f.dup_risk] || ['mut', f.dup_risk]
  return <Badge kind={kind}>{label}{f.dup_score != null ? ` · ${f.dup_score}` : ''}</Badge>
}

function DupCard({ f, onUpdated, showToast }) {
  const [busy, setBusy] = useState(false)
  const check = async () => {
    setBusy(true)
    try {
      const updated = await api.post(`/api/findings/${f.id}/dup-check`)
      onUpdated(updated)
      showToast('Riesgo de duplicado evaluado ✓')
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }
  const score = f.dup_score ?? 0
  const color = f.dup_risk === 'high' ? 'var(--danger)' : f.dup_risk === 'medium' ? 'var(--warn)' : 'var(--accent)'
  return (
    <div className="card mt" style={{ background: 'var(--bg2)' }}>
      <div className="row spread wrap">
        <h3 style={{ margin: 0 }}>🔁 Riesgo de duplicado</h3>
        <button className="btn sm" onClick={check} disabled={busy}>
          {busy ? <><Spinner /> Evaluando…</> : '🧠 Evaluar con IA'}
        </button>
      </div>
      {f.dup_risk ? (
        <>
          <div className="row mt" style={{ gap: 10 }}>
            <div style={{ flex: 1, height: 8, background: 'var(--bg)', borderRadius: 5, overflow: 'hidden', border: '1px solid var(--border)' }}>
              <div style={{ width: `${score}%`, height: '100%', background: color, transition: 'width .3s' }} />
            </div>
            <DupBadge f={f} />
          </div>
          {f.dup_notes && <p className="small muted mt" style={{ whiteSpace: 'pre-line' }}>{f.dup_notes}</p>}
        </>
      ) : (
        <p className="small muted mt">Sin evaluar. Pulsa «Evaluar con IA» antes de reportar para no gastar reputación en duplicados.</p>
      )}
    </div>
  )
}

function ReproEditor({ steps, onChange }) {
  const set = (i, patch) => onChange(steps.map((s, j) => (j === i ? { ...s, ...patch } : s)))
  return (
    <div>
      {steps.map((s, i) => (
        <div key={i} className="card" style={{ marginBottom: 8, padding: 12 }}>
          <div className="row">
            <input value={s.title || ''} placeholder={`Paso ${i + 1}: título`}
              onChange={(e) => set(i, { title: e.target.value })} />
            <button className="btn sm ghost danger" onClick={() => onChange(steps.filter((_, j) => j !== i))}>✕</button>
          </div>
          <textarea rows={2} value={s.detail || ''} placeholder="Qué hacer y qué observar…"
            style={{ marginTop: 8 }} onChange={(e) => set(i, { detail: e.target.value })} />
          <input className="mono" value={s.command || ''} placeholder="Comando exacto (opcional)"
            style={{ marginTop: 8 }} onChange={(e) => set(i, { command: e.target.value })} />
          <input value={s.expected || ''} placeholder="¿Qué esperas encontrar? (ej. 200 + datos de B)"
            style={{ marginTop: 8 }} onChange={(e) => set(i, { expected: e.target.value })} />
          <input value={s.screenshot || ''} placeholder="📷 Captura que hay que tomar en este paso…"
            style={{ marginTop: 8 }} onChange={(e) => set(i, { screenshot: e.target.value })} />
        </div>
      ))}
      <button className="btn sm" onClick={() => onChange([...steps, { title: '', detail: '', command: '', expected: '', screenshot: '' }])}>
        ＋ Añadir paso
      </button>
      <details style={{ marginTop: 10 }}>
        <summary style={{ cursor: 'pointer', fontWeight: 700, color: 'var(--muted)' }}>
          📖 Valores que debes rellenar en los comandos (marcadores entre ángulos) — guía rápida
        </summary>
        <div style={{ marginTop: 6, fontSize: 12.5, lineHeight: 1.5, color: 'var(--muted)', background: 'var(--bg2)', padding: 10, borderRadius: 6 }}>
          Sustituye TODO lo que va entre marcadores angulares por tus datos reales antes de ejecutar.<br /><br />
          • <strong>{asset}</strong>: URL completa del objetivo dentro del scope (p. ej. <code>https://app.objetivo.com/api/usuarios/42</code>). Nunca uses un dominio ajeno al programa.<br />
          • <strong>{asset_b}</strong>: misma URL pero con el ID cambiado al de la Cuenta B (víctima).<br />
          • <strong>&lt;TOKEN_DE_A&gt;</strong>: token/cookie de sesión de tu Cuenta A (atacante). Cópialo de DevTools (Network > Authorization/Cookie) o de Burp HTTP history.<br />
          • <strong>&lt;TOKEN_DE_B&gt;</strong> / <strong>&lt;TOKEN-USUARIO-NORMAL&gt;</strong>: token de la Cuenta B (víctima) o de un usuario sin privilegios.<br />
          • <strong>&lt;COOKIE_DE_A&gt;</strong>: valor completo de la cookie de sesión de la Cuenta A.<br />
          • <strong>&lt;tu-usuario&gt;</strong>: tu nombre de usuario/alias en el programa (se usa en la cabecera User-Agent para identificarte como investigador autorizado).<br />
          • <strong>&lt;TU-ID&gt;.oastify.com</strong>: tu subdominio único de Burp Collaborator / interactsh (pestaña Collaborator de Burp, o ejecuta interactsh-client).<br />
          • <strong>&lt;CUPONUNICO&gt;</strong>: un cupón/saldo que tú mismo creaste y que solo tú puedes canjear.<br />
          • <strong>request.txt</strong>: fichero con la petición vulnerable copiada desde Burp (clic derecho > Copy to file).<br /><br />
          Nunca pongas credenciales reales de terceros, ni datos personales de usuarios ajenos, ni webshells destructivas. Todo se prueba con tus propias cuentas de prueba y PoCs inocuos.
        </div>
      </details>
    </div>
  )
}

function FindingDetail({ finding, onClose, onSaved, showToast }) {
  const [f, setF] = useState({ ...finding, cvss: finding.cvss ?? '', cvss_vector: finding.cvss_vector || '', screenshots: finding.screenshots || [] })
  const [edit, setEdit] = useState(false)
  const [saving, setSaving] = useState(false)
  const [guiding, setGuiding] = useState(false)
  const [reproOutputs, setReproOutputs] = useState({})
  const [reproAnalysis, setReproAnalysis] = useState({})
  const [reproAnalyzing, setReproAnalyzing] = useState(null)
  const [evidenceKey, setEvidenceKey] = useState(0)

  const analyzeStep = async (i) => {
    const s = (f.reproduction || [])[i]
    if (!s) return
    const output = (reproOutputs[i] || '').trim()
    if (!output) return showToast('Pega primero la salida del comando en el cuadro de texto', true)
    setReproAnalyzing(i)
    try {
      const res = await api.post(`/api/findings/${f.id}/analyze-output`, {
        step_index: i,
        command: s.command,
        output,
      })
      setReproAnalysis({ ...reproAnalysis, [i]: res })
    } catch (e) { showToast(e.message, true) }
    setReproAnalyzing(null)
  }

  const runGated = async (path, payload) => {
    let res = await api.post(path, payload)
    if (res && res.requires_approval) {
      const a = res.approval || {}
      const ok = window.confirm(
        `🔐 Aprobación humana requerida\n\nAcción: ${a.action || 'ejecución'}\nDetalle: ${a.detail || ''}\n\n¿Aprobar la ejecución?`
      )
      try {
        await api.post(`/api/approvals/${a.id}/decide`, { decision: ok ? 'approved' : 'rejected' })
      } catch (e) { showToast(e.message, true); return null }
      if (!ok) { showToast('Ejecución rechazada y registrada'); return null }
      res = await api.post(path, { ...payload, approval_id: a.id })
    }
    return res
  }

  const verifyStep = async (i) => {
    const s = (f.reproduction || [])[i]
    if (!s) return
    if (!(s.command || '').trim()) {
      return showToast('Este paso no tiene comando para verificar automáticamente', true)
    }
    setReproAnalyzing(i)
    try {
      const res = await runGated(`/api/findings/${f.id}/verify`, {
        step_index: i,
        command: s.command,
      })
      if (!res) { setReproAnalyzing(null); return }
      setReproAnalysis({ ...reproAnalysis, [i]: res })
      if (res.evidence) setEvidenceKey((k) => k + 1)
      if (res.comando_ejecutado) {
        showToast(res.verdict === 'confirma' ? '✅ El comando confirmó el fallo' : 'Verificación completada')
      }
    } catch (e) { showToast(e.message, true) }
    setReproAnalyzing(null)
  }

  const retestStep = async (i) => {
    const s = (f.reproduction || [])[i]
    if (!s) return
    setReproAnalyzing(i)
    try {
      const res = await runGated(`/api/findings/${f.id}/retest`, { step_index: i, command: s.command })
      if (!res) { setReproAnalyzing(null); return }
      setReproAnalysis({ ...reproAnalysis, [i]: res.retest })
      if (res.finding) {
        setF((prev) => ({
          ...prev,
          last_retest_at: res.finding.last_retest_at,
          last_retest_verdict: res.finding.last_retest_verdict,
          retest_count: res.finding.retest_count,
        }))
      }
      setEvidenceKey((k) => k + 1)
      showToast('Retest guardado como evidencia ✓')
    } catch (e) { showToast(e.message, true) }
    setReproAnalyzing(null)
  }

  const payload = () => ({
    ...f,
    cvss: f.cvss === '' || f.cvss == null ? null : parseFloat(f.cvss),
    cvss_vector: f.cvss_vector || '',
    reproduction: f.reproduction || [],
  })

  const applyServer = (updated) => setF({ ...updated, cvss: updated.cvss ?? '', cvss_vector: updated.cvss_vector || '', screenshots: updated.screenshots || [] })

  const save = async () => {
    setSaving(true)
    try {
      const saved = await api.put(`/api/findings/${f.id}`, payload())
      applyServer(saved)
      setEdit(false)
      onSaved()
      showToast('Hallazgo guardado ✓')
    } catch (e) { showToast(e.message, true) }
    setSaving(false)
  }

  const genGuide = async () => {
    setGuiding(true)
    try {
      const saved = await api.post(`/api/findings/${f.id}/guide`)
      applyServer(saved)
      onSaved()
      showToast('Guía de reproducción generada 🧠')
    } catch (e) { showToast(e.message, true) }
    setGuiding(false)
  }

  return (
    <Modal title={edit ? 'Editar hallazgo' : f.title} onClose={onClose} wide>
      <div className="row wrap" style={{ marginBottom: 12 }}>
        <SevBadge sev={f.severity} />
        {f.cvss !== '' && f.cvss != null && <Badge kind="mut">CVSS {f.cvss}</Badge>}
        {f.cvss_vector && <Badge kind="mut">{f.cvss_vector}</Badge>}
        {f.cwe && <Badge kind="mut">{f.cwe}</Badge>}
        <Badge kind="platform">{f.asset || 'activo sin definir'}</Badge>
        <Badge kind={f.source === 'ai' ? 'ok' : 'mut'}>{f.source === 'ai' ? '🧠 IA' : '✍️ manual'}</Badge>
        <span className="grow" />
        {!edit && <button className="btn sm" onClick={genGuide} disabled={guiding}>
          {guiding ? <><Spinner /> Generando…</> : '🧠 Generar guía paso a paso'}
        </button>}
        {!edit && <button className="btn sm" onClick={() => setEdit(true)}>✏️ Editar</button>}
      </div>
      {guiding && (
        <div className="small muted" style={{ marginBottom: 10 }}>
          La IA está redactando una guía muy detallada (Burp Suite, cuentas, capturas…). Con un
          modelo local en CPU puede tardar varios minutos; no cierres esta ventana.
        </div>
      )}

      {edit ? (
        <div>
          <label>Título</label>
          <input value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} />
          <div className="row wrap" style={{ gap: 10 }}>
            <div className="grow"><label>Severidad</label>
              <select value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}>
                {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
              </select></div>
            <div className="grow"><label>CVSS</label>
              <input type="number" step="0.1" min="0" max="10" value={f.cvss}
                onChange={(e) => setF({ ...f, cvss: e.target.value })} /></div>
            <div className="grow"><label>CWE</label>
              <input value={f.cwe} placeholder="CWE-79" onChange={(e) => setF({ ...f, cwe: e.target.value })} /></div>
            <div className="grow"><label>Estado</label>
              <select value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}>
                {FINDING_STATUSES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select></div>
          </div>
          <label>Activo afectado</label>
          <input className="mono" value={f.asset} onChange={(e) => setF({ ...f, asset: e.target.value })} />
          <label>Tipo de vulnerabilidad</label>
          <input value={f.vuln_type} placeholder="XSS reflejado, IDOR, SSRF…" onChange={(e) => setF({ ...f, vuln_type: e.target.value })} />
          <label>Descripción</label>
          <textarea rows={4} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
          <label>Impacto</label>
          <textarea rows={3} value={f.impact} onChange={(e) => setF({ ...f, impact: e.target.value })} />
          <label>Remediación</label>
          <textarea rows={2} value={f.remediation} onChange={(e) => setF({ ...f, remediation: e.target.value })} />
          <label>Pasos de reproducción</label>
          <ReproEditor steps={f.reproduction || []} onChange={(reproduction) => setF({ ...f, reproduction })} />
          <label>Evidencia</label>
          <textarea rows={4} className="mono" value={f.evidence} onChange={(e) => setF({ ...f, evidence: e.target.value })} />
          <CvssCalc value={f.cvss_vector}
            onApply={(vals) => setF((prev) => ({ ...prev, ...vals }))} />
          <div className="row spread mt">
            <button className="btn ghost" onClick={() => setEdit(false)}>Cancelar</button>
            <button className="btn primary" onClick={save} disabled={saving}>
              {saving ? <Spinner /> : '💾 Guardar'}
            </button>
          </div>
        </div>
      ) : (
        <div>
          <SubmitCard f={f} showToast={showToast}
            onUpdated={(updated) => { applyServer(updated); onSaved() }} />
          <DupCard f={f} showToast={showToast}
            onUpdated={(updated) => { applyServer(updated); onSaved() }} />
          <SuggestedPayloads finding={f} />
          <EvidenceCard finding={f} refreshKey={evidenceKey} showToast={showToast} />
          {f.guide && (
            <div className="card mt" style={{ background: 'var(--bg2)' }}>
              <h3>📖 Guía de reproducción</h3>
              <BurpPrimer />
              <Markdown text={f.guide} />
            </div>
          )}
          {f.description && (<><h3 className="mt">Descripción</h3><p>{f.description}</p></>)}
          {(f.reproduction || []).length > 0 && (
            <>
              <h3 className="mt">🔁 Pasos para recrearla</h3>
              {f.reproduction.map((s, i) => {
                const analyzed = reproAnalysis[i]
                const showAnalyze = true // siempre disponible: verificar, retest o pegar salida manual
                return (
                  <div key={i} className="step" style={{ marginBottom: 10 }}>
                    <div className="step-body" style={{ borderTop: 'none' }}>
                      <div className="row spread">
                        <strong>{i + 1}. {s.title}</strong>
                        <span className="row" style={{ gap: 6 }}>
                          {s.proxy && <Badge kind="warn">🌐 Activa el proxy de Burp</Badge>}
                          {analyzed && <Badge kind={analyzed.confirma_vulnerabilidad ? 'ok' : 'mut'}>
                            {analyzed.verdict === 'confirma' ? '✅ Confirma el fallo' :
                             analyzed.verdict === 'descarta' ? '🚫 Descarta el fallo' : '⚪ Inconcluso'}
                          </Badge>}
                        </span>
                      </div>
                      {s.detail && <Markdown text={s.detail} />}
                      {s.expected && (
                        <div className="small muted" style={{ marginTop: 4 }}>
                          <strong>¿Qué esperas encontrar?</strong> {s.expected}
                        </div>
                      )}
                      {s.command && (
                        <div style={{ marginTop: 6 }}>
                          <div className="row spread"><span /><CopyBtn text={s.command} /></div>
                          <pre className="code">{s.command}</pre>
                        </div>
                      )}
                      <div className="camera-note">
                        <strong>📸 Captura que debes hacer:</strong> {s.screenshot || defaultCaptureHint(f, s, i)}
                      </div>
                      {showAnalyze && (
                        <div style={{ marginTop: 8, padding: 10, background: 'var(--bg2)', borderRadius: 8, border: '1px solid var(--border)' }}>
                          <div>
                            <strong>🔍 Pegar salida del comando para analizar</strong>{' '}
                            <span className="small muted">(copia y pega aquí lo que devolvió la terminal o Burp)</span>
                          </div>
                          <textarea rows={2} className="mono" value={reproOutputs[i] || ''}
                            placeholder="Pega aquí la salida completa del comando…"
                            style={{ width: '100%', marginTop: 6, fontSize: 12 }}
                            onChange={(e) => setReproOutputs({ ...reproOutputs, [i]: e.target.value })} />
                          <div style={{ marginTop: 6 }}>
                            <button className="btn sm" onClick={() => analyzeStep(i)}
                              disabled={reproAnalyzing === i || !(reproOutputs[i] || '').trim()}>
                              {reproAnalyzing === i ? <><Spinner /> Analizando…</> : 'Analizar salida'}
                            </button>
                            {s.command && (
                              <button className="btn sm" onClick={() => verifyStep(i)}
                                disabled={reproAnalyzing === i}>
                                {reproAnalyzing === i ? <><Spinner /> Verificando…</> : '⚡ Verificar automáticamente'}
                              </button>
                            )}
                            {s.command && (
                              <button className="btn sm ghost" onClick={() => retestStep(i)}
                                disabled={reproAnalyzing === i}>
                                🔁 Retest
                              </button>
                            )}
                            <button className="btn sm ghost" onClick={() => {
                              setReproOutputs({ ...reproOutputs, [i]: '' })
                              setReproAnalysis({ ...reproAnalysis, [i]: undefined })
                            }}>Limpiar</button>
                          </div>
                          {analyzed && (
                            <div style={{ marginTop: 8, padding: 8, background: 'var(--panel)', borderRadius: 6 }}>
                              <div className="small" style={{ fontWeight: 700, marginBottom: 4 }}>
                                Resultado del análisis
                              </div>
                              {analyzed.comando_ejecutado && (
                                <div className="small muted" style={{ marginBottom: 4 }}>
                                  <strong>Comando ejecutado:</strong>{' '}
                                  <code style={{ fontSize: 11 }}>{analyzed.comando_ejecutado}</code>
                                </div>
                              )}
                              <div className="small muted">{analyzed.explicacion}</div>
                              <div className="small" style={{ marginTop: 4 }}><strong>Por qué:</strong> {analyzed.por_que}</div>
                              {analyzed.siguiente_paso && (
                                <div className="small" style={{ marginTop: 4 }}><strong>Siguiente paso:</strong> {analyzed.siguiente_paso}</div>
                              )}
                              {analyzed.consejos && (
                                <div className="small muted" style={{ marginTop: 4 }}><strong>Consejos:</strong> {analyzed.consejos}</div>
                              )}
                              {analyzed.capturas_sugeridas && analyzed.capturas_sugeridas.length > 0 && (
                                <div className="small muted" style={{ marginTop: 4 }}>
                                  <strong>Capturas sugeridas:</strong> {analyzed.capturas_sugeridas.join(', ')}
                                </div>
                              )}
                              {analyzed.salida_cruda && (
                                <details style={{ marginTop: 6 }}>
                                  <summary className="small muted" style={{ cursor: 'pointer' }}>Ver salida cruda del comando</summary>
                                  <pre className="code" style={{ marginTop: 4, fontSize: 11 }}>{analyzed.salida_cruda}</pre>
                                </details>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
            </>
          )}
          {f.impact && (<><h3 className="mt">💥 Impacto</h3><p>{f.impact}</p></>)}
          {f.remediation && (<><h3 className="mt">🛠 Remediación</h3><p>{f.remediation}</p></>)}
          {f.evidence && (
            <><h3 className="mt">🧾 Evidencia</h3><pre className="code output">{f.evidence}</pre></>
          )}
        </div>
      )}
      {!edit && (
        <ScreenshotManager finding={f} onUpdated={(updated) => { applyServer(updated); onSaved() }}
          showToast={showToast} />
      )}
    </Modal>
  )
}

export default function FindingsTab({ project, onChanged, showToast, tourFocus, tourFocusId, onSectionDone, onFindingFocus }) {
  const [findings, setFindings] = useState(null)
  const [detail, setDetail] = useState(null)
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState(EMPTY)

  const load = useCallback(() => api.get(`/api/projects/${project.id}/findings`).then(setFindings), [project.id])
  useEffect(() => { load() }, [load])

  useEffect(() => {
    if (tourFocus === 'findings') {
      const el = document.getElementById('findings-section')
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus])

  useEffect(() => {
    if (tourFocus === 'finding' && tourFocusId) {
      const el = document.getElementById(`finding-${tourFocusId}`)
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'start' })
        setDetail(findings.find((f) => f.id === tourFocusId) || null)
      }
    }
  }, [tourFocus, tourFocusId, findings])

  const create = async () => {
    if (!form.title.trim()) return showToast('El hallazgo necesita un título', true)
    try {
      await api.post(`/api/projects/${project.id}/findings`, {
        ...form, cvss: form.cvss === '' ? null : parseFloat(form.cvss),
      })
      setCreating(false)
      setForm(EMPTY)
      load(); onChanged()
      onSectionDone?.()
      showToast('Hallazgo creado ✓')
    } catch (e) { showToast(e.message, true) }
  }

  const remove = async (fid, title) => {
    if (!confirm(`¿Eliminar el hallazgo «${title}»?`)) return
    await api.del(`/api/findings/${fid}`)
    load(); onChanged()
  }

  const setStatus = async (f, status) => {
    await api.put(`/api/findings/${f.id}`, { ...f, status })
    load()
  }

  return (
    <div id="findings-section">
      <div className="row spread">
        <p className="muted">Todo lo encontrado queda guardado aquí. Verifica cada hallazgo y revisa su riesgo de duplicado antes de reportarlo.</p>
        <button className="btn" onClick={() => { setForm(EMPTY); setCreating(true) }}>＋ Añadir manual</button>
      </div>

      {!findings ? <div className="mt"><Spinner /> Cargando…</div> : findings.length === 0 ? (
        <div className="mt"><Empty icon="🐞">
          Aún no hay vulnerabilidades. Lanza un escaneo con IA, confirma una hipótesis de la pestaña Metodología o añade un hallazgo manual.
        </Empty></div>
      ) : (
        <div className="card mt" style={{ padding: 6 }}>
          <table>
            <thead><tr>
              <th>Severidad</th><th>Título</th><th>Activo</th><th>CVSS</th><th>📸</th><th>Enviar</th><th>Duplicado</th><th>Estado</th><th>Origen</th><th />
            </tr></thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} id={`finding-${f.id}`} className="clickable" onClick={() => setDetail(f)}>
                  <td><SevBadge sev={f.severity} /></td>
                  <td><strong>{f.title}</strong><div className="small muted">{f.vuln_type}</div></td>
                  <td className="mono small">{f.asset}</td>
                  <td>{f.cvss ?? '—'}</td>
                  <td className="small">{(f.screenshots || []).length || '—'}</td>
                  <td><SubmitBadge f={f} /></td>
                  <td><DupBadge f={f} /></td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <select value={f.status} style={{ width: 130, padding: '4px 8px', fontSize: 12 }}
                      onChange={(e) => setStatus(f, e.target.value)}>
                      {FINDING_STATUSES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                    </select>
                  </td>
                  <td>{f.source === 'ai' ? '🧠' : '✍️'}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <button className="btn sm ghost danger" onClick={() => remove(f.id, f.title)}>✕</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {detail && (
        <FindingDetail finding={detail} onClose={() => setDetail(null)}
          onSaved={() => { load(); onChanged() }} showToast={showToast} />
      )}

      {creating && (
        <Modal title="Añadir hallazgo manual" onClose={() => setCreating(false)} wide>
          <label>Título *</label>
          <input value={form.title} placeholder="XSS reflejado en el parámetro q de /search"
            onChange={(e) => setForm({ ...form, title: e.target.value })} autoFocus />
          <div className="row" style={{ gap: 10 }}>
            <div className="grow"><label>Severidad</label>
              <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
              </select></div>
            <div className="grow"><label>CVSS</label>
              <input type="number" step="0.1" value={form.cvss} onChange={(e) => setForm({ ...form, cvss: e.target.value })} /></div>
            <div className="grow"><label>CWE</label>
              <input value={form.cwe} placeholder="CWE-79" onChange={(e) => setForm({ ...form, cwe: e.target.value })} /></div>
          </div>
          <label>Activo afectado</label>
          <input className="mono" value={form.asset} placeholder="https://app.example.com/search"
            onChange={(e) => setForm({ ...form, asset: e.target.value })} />
          <label>Descripción</label>
          <textarea value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <label>Impacto</label>
          <textarea rows={2} value={form.impact} onChange={(e) => setForm({ ...form, impact: e.target.value })} />
          <label>Pasos de reproducción</label>
          <ReproEditor steps={form.reproduction} onChange={(reproduction) => setForm({ ...form, reproduction })} />
          <label>Evidencia (salida, respuesta HTTP, captura en texto…)</label>
          <textarea rows={3} className="mono" value={form.evidence} onChange={(e) => setForm({ ...form, evidence: e.target.value })} />
          <CvssCalc value={form.cvss_vector}
            onApply={(vals) => setForm((prev) => ({ ...prev, ...vals }))} />
          <p className="small muted mt">Podrás subir las capturas de pantalla (evidencia visual) justo después de crear el hallazgo.</p>
          <div className="row spread mt">
            <button className="btn ghost" onClick={() => setCreating(false)}>Cancelar</button>
            <button className="btn primary" onClick={create}>Crear hallazgo</button>
          </div>
        </Modal>
      )}
    </div>
  )
}
