import React, { useEffect, useState } from 'react'
import { api } from '../api'

function KeyValueBlock({ title, desc, cookies, setCookies, headers, setHeaders }) {
  const [ck, setCk] = useState('')
  const [cv, setCv] = useState('')
  const [hk, setHk] = useState('')
  const [hv, setHv] = useState('')

  const addCookie = () => {
    if (!ck.trim()) return
    setCookies({ ...cookies, [ck.trim()]: cv })
    setCk(''); setCv('')
  }
  const removeCookie = (k) => {
    const next = { ...cookies }; delete next[k]; setCookies(next)
  }
  const addHeader = () => {
    if (!hk.trim()) return
    setHeaders({ ...headers, [hk.trim()]: hv })
    setHk(''); setHv('')
  }
  const removeHeader = (k) => {
    const next = { ...headers }; delete next[k]; setHeaders(next)
  }

  return (
    <div style={{ marginTop: 10, padding: 10, border: '1px solid var(--border)', borderRadius: 8 }}>
      <h4 style={{ margin: '0 0 4px' }}>{title}</h4>
      {desc && <p className="small muted" style={{ marginBottom: 8 }}>{desc}</p>}
      <div className="small muted" style={{ marginBottom: 4 }}>🍪 Cookies</div>
      {Object.keys(cookies).length === 0 && <div className="small muted">Sin cookies configuradas.</div>}
      {Object.entries(cookies).map(([k, v]) => (
        <div key={k} className="row" style={{ gap: 6, marginBottom: 4 }}>
          <code style={{ fontSize: 12, minWidth: 120 }}>{k}</code>
          <span className="small muted grow" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{String(v)}</span>
          <button className="btn sm ghost danger" onClick={() => removeCookie(k)}>✕</button>
        </div>
      ))}
      <div className="row" style={{ gap: 6, marginBottom: 10 }}>
        <input placeholder="nombre (ej. session)" value={ck} onChange={(e) => setCk(e.target.value)} style={{ maxWidth: 160 }} />
        <input placeholder="valor de la cookie" value={cv} onChange={(e) => setCv(e.target.value)} />
        <button className="btn sm" onClick={addCookie}>＋ Añadir cookie</button>
      </div>
      <div className="small muted" style={{ marginBottom: 4 }}>📋 Headers personalizados</div>
      {Object.keys(headers).length === 0 && <div className="small muted">Sin headers configurados.</div>}
      {Object.entries(headers).map(([k, v]) => (
        <div key={k} className="row" style={{ gap: 6, marginBottom: 4 }}>
          <code style={{ fontSize: 12, minWidth: 120 }}>{k}</code>
          <span className="small muted grow" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{String(v)}</span>
          <button className="btn sm ghost danger" onClick={() => removeHeader(k)}>✕</button>
        </div>
      ))}
      <div className="row" style={{ gap: 6 }}>
        <input placeholder="cabecera (ej. X-Custom-Header)" value={hk} onChange={(e) => setHk(e.target.value)} style={{ maxWidth: 200 }} />
        <input placeholder="valor" value={hv} onChange={(e) => setHv(e.target.value)} />
        <button className="btn sm" onClick={addHeader}>＋ Añadir header</button>
      </div>
    </div>
  )
}

/**
 * Configuración de sesión del proyecto: cookies y headers de las cuentas A y B.
 * Se usan en ⚡/🔁 (placeholders <COOKIES_A>/<COOKIES_B>) y en el auto-probe de IDOR.
 */
export default function SessionConfig({ project, showToast }) {
  const [open, setOpen] = useState(false)
  const [cookies, setCookies] = useState({})
  const [headers, setHeaders] = useState({})
  const [cookiesB, setCookiesB] = useState({})
  const [headersB, setHeadersB] = useState({})
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [requireApproval, setRequireApproval] = useState(false)
  const [autoPipeline, setAutoPipeline] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const data = await api.get(`/api/projects/${project.id}/session`)
      setCookies(data.cookies || {})
      setHeaders(data.headers || {})
      setCookiesB(data.cookies_b || {})
      setHeadersB(data.headers_b || {})
      const ap = await api.get(`/api/projects/${project.id}/approval-setting`).catch(() => null)
      setRequireApproval(!!(ap && ap.require_approval))
      const au = await api.get(`/api/projects/${project.id}/automation-setting`).catch(() => null)
      setAutoPipeline(au ? !!au.auto_pipeline : true)
    } catch (e) { showToast(e.message, true) }
    setLoading(false)
  }

  useEffect(() => { if (open) load() }, [open]) // eslint-disable-line react-hooks/exhaustive-deps

  const importFromBrowser = async () => {
    try {
      const res = await api.post(`/api/projects/${project.id}/session/from-browser`)
      showToast(`Cookies importadas del navegador: A=${res.a.account} (${res.a.count})` +
        (res.b ? ` · B=${res.b.account} (${res.b.count})` : ' · B sin cookies') + ' ✓')
      load()
    } catch (e) { showToast(e.message, true) }
  }

  const save = async () => {
    setSaving(true)
    try {
      await api.post(`/api/projects/${project.id}/session`, {
        cookies, headers, cookies_b: cookiesB, headers_b: headersB,
      })
      await api.post(`/api/projects/${project.id}/approval-setting`, { require_approval: requireApproval })
      await api.post(`/api/projects/${project.id}/automation-setting`, { auto_pipeline: autoPipeline })
      showToast('Sesión y configuración guardadas ✓')
    } catch (e) { showToast(e.message, true) }
    setSaving(false)
  }

  if (!open) {
    return (
      <div className="mt" style={{ marginBottom: 8 }}>
        <button className="btn sm ghost" onClick={() => setOpen(true)}>
          🔐 Configurar sesión del proyecto (Cuentas A y B · cookies/headers · automatización)
        </button>
      </div>
    )
  }

  return (
    <div className="card mt" style={{ background: 'var(--bg2)', border: '1px solid var(--border)' }}>
      <div className="row spread" style={{ marginBottom: 8 }}>
        <strong>🔐 Sesión del proyecto (Cuentas A y B)</strong>
        <div className="row wrap" style={{ gap: 6 }}>
          <button className="btn sm" onClick={importFromBrowser}>🍪 Importar del navegador</button>
          <button className="btn sm" onClick={save} disabled={saving}>
            {saving ? 'Guardando…' : '💾 Guardar sesión'}
          </button>
          <button className="btn sm ghost" onClick={() => setOpen(false)}>Cerrar</button>
        </div>
      </div>
      <p className="small muted" style={{ marginBottom: 8 }}>
        Configura las cookies/headers de tus dos cuentas de prueba. Se usan en el verificador
        (placeholders <code>&lt;COOKIE_DE_A&gt;</code> / <code>&lt;COOKIES_A&gt;</code> y{' '}
        <code>&lt;COOKIE_DE_B&gt;</code> / <code>&lt;COOKIES_B&gt;</code>) y en el{' '}
        <b>auto-probe de IDOR</b>: si Cuenta A y Cuenta B reciben los mismos datos sensibles para
        el mismo objeto, crea un hallazgo de IDOR confirmado con evidencias.
      </p>
      {loading ? <span className="spinner" /> : (
        <>
          <KeyValueBlock
            title="🅰️ Cuenta A (atacante)"
            desc="Sesión de tu cuenta de prueba A. Es la que se inyecta por defecto en <COOKIES>."
            cookies={cookies} setCookies={setCookies}
            headers={headers} setHeaders={setHeaders}
          />
          <KeyValueBlock
            title="🅱️ Cuenta B (víctima)"
            desc="Sesión de tu segunda cuenta de prueba. El auto-probe la usa para confirmar IDOR/BFLA cruzado."
            cookies={cookiesB} setCookies={setCookiesB}
            headers={headersB} setHeaders={setHeadersB}
          />
          <p className="small muted" style={{ marginTop: 8 }}>
            Cuenta A: <b>{Object.keys(cookies).length}</b> cookies / <b>{Object.keys(headers).length}</b> headers ·
            Cuenta B: <b>{Object.keys(cookiesB).length}</b> cookies / <b>{Object.keys(headersB).length}</b> headers.
            No guardes contraseñas de terceros ni tokens ajenos: solo tus cuentas de prueba.
          </p>
          <label className="row" style={{ gap: 8, marginTop: 10, alignItems: 'center' }}>
            <input type="checkbox" checked={requireApproval}
              onChange={(e) => setRequireApproval(e.target.checked)} style={{ width: 'auto' }} />
            <span>🔐 Pedir aprobación humana antes de ejecutar verificaciones/retest (gate de aprobación)</span>
          </label>
          <p className="small muted" style={{ marginTop: 4 }}>
            Si está activo, al pulsar ⚡/🔁 se te pedirá confirmar la ejecución y quedará registro en la
            bitácora de aprobaciones.
          </p>
          <label className="row" style={{ gap: 8, marginTop: 10, alignItems: 'center' }}>
            <input type="checkbox" checked={autoPipeline}
              onChange={(e) => setAutoPipeline(e.target.checked)} style={{ width: 'auto' }} />
            <span>🤖 Pipeline automático tras cada escaneo (análisis JS + revisión de código OWASP + auto-probe + triaje)</span>
          </label>
        </>
      )}
    </div>
  )
}
