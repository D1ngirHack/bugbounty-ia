import React, { useEffect, useRef, useState } from 'react'
import { api } from '../api'
import { Badge, CopyBtn, Spinner } from './ui'

const EMPTY = { kind: 'http_exchange', title: '', method: 'GET', url: '', status_code: '', request: '', response: '', output: '' }

/** Evidencias de tráfico/comando ligadas al hallazgo (idea estilo ARTEX, reimplementada). */
export default function EvidenceCard({ finding, refreshKey, showToast }) {
  const [items, setItems] = useState(null)
  const [open, setOpen] = useState(false)
  const [form, setForm] = useState(EMPTY)
  const [busy, setBusy] = useState(false)
  const [burpOpen, setBurpOpen] = useState(false)
  const [burpBusy, setBurpBusy] = useState(false)
  const [burpHistory, setBurpHistory] = useState(null)
  const fileRef = useRef(null)

  const load = async () => {
    try { setItems(await api.get(`/api/findings/${finding.id}/evidence`)) }
    catch (e) { showToast(e.message, true) }
  }

  useEffect(() => { load() }, [finding.id, refreshKey]) // eslint-disable-line react-hooks/exhaustive-deps

  const add = async () => {
    setBusy(true)
    try {
      await api.post(`/api/findings/${finding.id}/evidence`, {
        ...form,
        status_code: form.status_code === '' ? null : parseInt(form.status_code, 10),
      })
      setForm(EMPTY)
      setOpen(false)
      await load()
      showToast('Evidencia añadida ✓')
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }

  const remove = async (id) => {
    try { await api.del(`/api/findings/${finding.id}/evidence/${id}`); load() }
    catch (e) { showToast(e.message, true) }
  }

  const loadBurp = async () => {
    setBurpBusy(true)
    setBurpOpen(true)
    try {
      const st = await api.get('/api/burp-mcp/status')
      if (!st.available) {
        setBurpHistory({ available: false })
        return
      }
      const hist = await api.get('/api/burp-mcp/history')
      setBurpHistory(hist)
    } catch (e) {
      setBurpHistory({ available: false, error: e.message })
    }
    setBurpBusy(false)
  }

  const attachBurp = async (entry) => {
    setBurpBusy(true)
    try {
      await api.post(`/api/findings/${finding.id}/evidence/from-burp`, { entry })
      showToast('Evidencia importada de Burp ✓')
      await load()
    } catch (e) { showToast(e.message, true) }
    setBurpBusy(false)
  }

  const importHar = async (e) => {
    const file = e.target.files && e.target.files[0]
    e.target.value = ''
    if (!file) return
    setBurpBusy(true)
    try {
      const fd = new FormData()
      fd.append('file', file)
      const res = await api.upload(`/api/findings/${finding.id}/evidence/from-har`, fd)
      showToast(`HAR importado: ${res.imported} evidencias (${res.skipped} saltadas) ✓`)
      await load()
    } catch (err) { showToast(err.message, true) }
    setBurpBusy(false)
  }

  return (
    <div className="card mt" style={{ background: 'var(--bg2)' }}>
      <div className="row spread wrap" style={{ alignItems: 'center' }}>
        <h3 style={{ margin: 0 }}>📎 Evidencias de tráfico ({items ? items.length : '…'})</h3>
        <div className="row" style={{ gap: 6 }}>
          {finding.last_retest_verdict && (
            <Badge kind={finding.last_retest_verdict === 'confirma' ? 'ok' : 'mut'}>
              Último retest: {finding.last_retest_verdict} ({finding.retest_count || 0})
            </Badge>
          )}
          <button className="btn sm" onClick={loadBurp} disabled={burpBusy}>📥 Importar de Burp MCP</button>
          <button className="btn sm" onClick={() => fileRef.current && fileRef.current.click()} disabled={burpBusy}>📥 Importar HAR</button>
          <a className="btn sm" href={`/api/findings/${finding.id}/evidence/export?format=har`} target="_blank" rel="noreferrer">📤 Exportar HAR</a>
          <input ref={fileRef} type="file" accept=".har,.json,application/json" style={{ display: 'none' }} onChange={importHar} />
          <button className="btn sm" onClick={() => setOpen(!open)}>{open ? 'Cerrar' : '＋ Añadir evidencia'}</button>
        </div>
      </div>
      {burpOpen && (
        <div style={{ marginTop: 8, padding: 10, border: '1px solid var(--border)', borderRadius: 8 }}>
          <div className="row spread">
            <strong>📥 Historial de Burp MCP</strong>
            <button className="btn sm ghost" onClick={() => setBurpOpen(false)}>Cerrar</button>
          </div>
          {burpBusy && !burpHistory ? <div className="mt"><Spinner /> Consultando Burp…</div> : !burpHistory?.available ? (
            <p className="small muted" style={{ marginTop: 6 }}>
              Servidor MCP de Burp no disponible. Instala/activa la extensión MCP en Burp y configura
              BUGBOUNTY_BURP_MCP_URL si su URL no es http://127.0.0.1:1337.
            </p>
          ) : (
            <div style={{ marginTop: 6 }}>
              <p className="small muted">Entradas de HTTP history ({burpHistory.count || (burpHistory.history || []).length}):</p>
              {(burpHistory.history || []).slice(0, 25).map((entry, idx) => (
                <div key={idx} className="row spread" style={{ gap: 8, marginBottom: 4, alignItems: 'center' }}>
                  <span className="small mono grow" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {entry.method || '?'} {entry.url || entry.path || JSON.stringify(entry).slice(0, 80)}
                    {entry.status || entry.status_code ? ` · ${entry.status || entry.status_code}` : ''}
                  </span>
                  <button className="btn sm" onClick={() => attachBurp(entry)} disabled={burpBusy}>Adjuntar</button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      {finding.last_retest_at && (
        <div className="small muted" style={{ marginTop: 4 }}>Último retest: {finding.last_retest_at}</div>
      )}
      {open && (
        <div style={{ marginTop: 8, padding: 10, border: '1px solid var(--border)', borderRadius: 8 }}>
          <div className="row wrap" style={{ gap: 8 }}>
            <select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })} style={{ maxWidth: 180 }}>
              <option value="http_exchange">Petición/respuesta HTTP</option>
              <option value="command">Comando / salida</option>
              <option value="note">Nota</option>
            </select>
            <input placeholder="Título (ej. GET /api/users/43 con token de A)" value={form.title}
              onChange={(e) => setForm({ ...form, title: e.target.value })} className="grow" />
          </div>
          {form.kind === 'http_exchange' && (
            <div className="row wrap" style={{ gap: 8, marginTop: 6 }}>
              <input placeholder="Método" value={form.method} style={{ maxWidth: 90 }}
                onChange={(e) => setForm({ ...form, method: e.target.value })} />
              <input placeholder="URL exacta" value={form.url} className="grow"
                onChange={(e) => setForm({ ...form, url: e.target.value })} />
              <input placeholder="Status (200)" value={form.status_code} style={{ maxWidth: 90 }}
                onChange={(e) => setForm({ ...form, status_code: e.target.value })} />
            </div>
          )}
          {form.kind === 'http_exchange' && (
            <>
              <textarea rows={3} className="mono" placeholder="Petición (cabeceras + cuerpo)" value={form.request}
                style={{ marginTop: 6, fontSize: 12, width: '100%' }}
                onChange={(e) => setForm({ ...form, request: e.target.value })} />
              <textarea rows={3} className="mono" placeholder="Respuesta (cabeceras + cuerpo)" value={form.response}
                style={{ marginTop: 6, fontSize: 12, width: '100%' }}
                onChange={(e) => setForm({ ...form, response: e.target.value })} />
            </>
          )}
          {form.kind === 'command' && (
            <>
              <textarea rows={2} className="mono" placeholder="Comando" value={form.request}
                style={{ marginTop: 6, fontSize: 12, width: '100%' }}
                onChange={(e) => setForm({ ...form, request: e.target.value })} />
              <textarea rows={3} className="mono" placeholder="Salida" value={form.output}
                style={{ marginTop: 6, fontSize: 12, width: '100%' }}
                onChange={(e) => setForm({ ...form, output: e.target.value })} />
            </>
          )}
          {form.kind === 'note' && (
            <textarea rows={3} placeholder="Nota / evidencia textual" value={form.output}
              style={{ marginTop: 6, width: '100%' }}
              onChange={(e) => setForm({ ...form, output: e.target.value })} />
          )}
          <div style={{ marginTop: 8 }}>
            <button className="btn sm primary" onClick={add} disabled={busy}>
              {busy ? <><Spinner /> Guardando…</> : '💾 Guardar evidencia'}
            </button>
          </div>
        </div>
      )}
      {!items ? <div className="mt"><Spinner /> Cargando…</div> : items.length === 0 ? (
        <p className="small muted" style={{ marginTop: 6 }}>
          Sin evidencias guardadas. Al pulsar ⚡/🔁 en un paso o usar «Analizar salida» se guardan aquí.
        </p>
      ) : (
        <div className="mt">
          {items.map((ev) => (
            <div key={ev.id} className="step" style={{ marginBottom: 6 }}>
              <div className="step-body" style={{ borderTop: 'none' }}>
                <div className="row spread wrap" style={{ alignItems: 'center' }}>
                  <span className="row wrap" style={{ gap: 6, alignItems: 'center' }}>
                    <Badge kind="platform">{ev.kind}</Badge>
                    {ev.status_code && <Badge kind="mut">HTTP {ev.status_code}</Badge>}
                    <strong>{ev.title || ev.url || 'Evidencia'}</strong>
                  </span>
                  <span className="small muted">{ev.source} · {ev.created_at}</span>
                </div>
                {ev.url && <div className="small mono muted" style={{ marginTop: 2 }}>{ev.method} {ev.url}</div>}
                {ev.request && (
                  <details style={{ marginTop: 4 }}>
                    <summary className="small muted" style={{ cursor: 'pointer' }}>Ver petición</summary>
                    <pre className="code" style={{ fontSize: 11 }}>{ev.request}</pre>
                  </details>
                )}
                {ev.response && (
                  <details style={{ marginTop: 4 }}>
                    <summary className="small muted" style={{ cursor: 'pointer' }}>Ver respuesta</summary>
                    <pre className="code" style={{ fontSize: 11 }}>{ev.response}</pre>
                  </details>
                )}
                {ev.output && (
                  <details style={{ marginTop: 4 }} open>
                    <summary className="small muted" style={{ cursor: 'pointer' }}>Ver salida</summary>
                    <pre className="code" style={{ fontSize: 11 }}>{ev.output}</pre>
                  </details>
                )}
                <div className="row spread" style={{ marginTop: 4 }}>
                  <CopyBtn text={ev.response || ev.output || ev.request || ''} />
                  <button className="btn sm ghost danger" onClick={() => remove(ev.id)}>Eliminar</button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
