import React, { useCallback, useEffect, useState } from 'react'
import { api, DUP_LABEL, FINDING_STATUSES, SEVERITIES } from '../api'
import { Badge, BurpPrimer, CopyBtn, Empty, Markdown, Modal, SevBadge, Spinner } from './ui'
import CvssCalc from './CvssCalc'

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
          <input value={s.screenshot || ''} placeholder="📷 Captura que hay que tomar en este paso…"
            style={{ marginTop: 8 }} onChange={(e) => set(i, { screenshot: e.target.value })} />
        </div>
      ))}
      <button className="btn sm" onClick={() => onChange([...steps, { title: '', detail: '', command: '', screenshot: '' }])}>
        ＋ Añadir paso
      </button>
    </div>
  )
}

function FindingDetail({ finding, onClose, onSaved, showToast }) {
  const [f, setF] = useState({ ...finding, cvss: finding.cvss ?? '', cvss_vector: finding.cvss_vector || '', screenshots: finding.screenshots || [] })
  const [edit, setEdit] = useState(false)
  const [saving, setSaving] = useState(false)
  const [guiding, setGuiding] = useState(false)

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
              {f.reproduction.map((s, i) => (
                <div key={i} className="step" style={{ marginBottom: 8 }}>
                  <div className="step-body" style={{ borderTop: 'none' }}>
                    <strong>{i + 1}. {s.title}</strong>
                    {s.detail && <Markdown text={s.detail} />}
                    {s.command && (
                      <div>
                        <div className="row spread"><span /><CopyBtn text={s.command} /></div>
                        <pre className="code">{s.command}</pre>
                      </div>
                    )}
                    <div className="camera-note">
                      <strong>📸 Captura que debes hacer:</strong> {s.screenshot || defaultCaptureHint(f, s, i)}
                    </div>
                  </div>
                </div>
              ))}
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

export default function FindingsTab({ project, onChanged, showToast }) {
  const [findings, setFindings] = useState(null)
  const [detail, setDetail] = useState(null)
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState(EMPTY)

  const load = useCallback(() => api.get(`/api/projects/${project.id}/findings`).then(setFindings), [project.id])
  useEffect(() => { load() }, [load])

  const create = async () => {
    if (!form.title.trim()) return showToast('El hallazgo necesita un título', true)
    try {
      await api.post(`/api/projects/${project.id}/findings`, {
        ...form, cvss: form.cvss === '' ? null : parseFloat(form.cvss),
      })
      setCreating(false)
      setForm(EMPTY)
      load(); onChanged()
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
    <div>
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
                <tr key={f.id} className="clickable" onClick={() => setDetail(f)}>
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
