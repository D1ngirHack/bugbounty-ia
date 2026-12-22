import React, { useEffect, useState } from 'react'
import { api } from '../api'

/**
 * Configuración de sesión del proyecto: cookies y headers que se inyectarán
 * automáticamente en los comandos curl que ejecute el verificador (⚡ Verificar
 * automáticamente) y que sustituyen a los placeholders <COOKIES> / <COOKIE_DE_A>.
 */
export default function SessionConfig({ project, showToast }) {
  const [open, setOpen] = useState(false)
  const [cookies, setCookies] = useState({})
  const [headers, setHeaders] = useState({})
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [newCookieKey, setNewCookieKey] = useState('')
  const [newCookieVal, setNewCookieVal] = useState('')
  const [newHeaderKey, setNewHeaderKey] = useState('')
  const [newHeaderVal, setNewHeaderVal] = useState('')
  const [requireApproval, setRequireApproval] = useState(false)
  const [autoPipeline, setAutoPipeline] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const data = await api.get(`/api/projects/${project.id}/session`)
      setCookies(data.cookies || {})
      setHeaders(data.headers || {})
      const ap = await api.get(`/api/projects/${project.id}/approval-setting`).catch(() => null)
      setRequireApproval(!!(ap && ap.require_approval))
      const au = await api.get(`/api/projects/${project.id}/automation-setting`).catch(() => null)
      setAutoPipeline(au ? !!au.auto_pipeline : true)
    } catch (e) { showToast(e.message, true) }
    setLoading(false)
  }

  useEffect(() => { if (open) load() }, [open]) // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    setSaving(true)
    try {
      await api.post(`/api/projects/${project.id}/session`, { cookies, headers })
      await api.post(`/api/projects/${project.id}/approval-setting`, { require_approval: requireApproval })
      await api.post(`/api/projects/${project.id}/automation-setting`, { auto_pipeline: autoPipeline })
      showToast('Sesión y configuración guardadas ✓')
    } catch (e) { showToast(e.message, true) }
    setSaving(false)
  }

  const addCookie = () => {
    if (!newCookieKey.trim()) return
    setCookies({ ...cookies, [newCookieKey.trim()]: newCookieVal })
    setNewCookieKey(''); setNewCookieVal('')
  }
  const removeCookie = (k) => {
    const next = { ...cookies }; delete next[k]; setCookies(next)
  }
  const addHeader = () => {
    if (!newHeaderKey.trim()) return
    setHeaders({ ...headers, [newHeaderKey.trim()]: newHeaderVal })
    setNewHeaderKey(''); setNewHeaderVal('')
  }
  const removeHeader = (k) => {
    const next = { ...headers }; delete next[k]; setHeaders(next)
  }

  if (!open) {
    return (
      <div className="mt" style={{ marginBottom: 8 }}>
        <button className="btn sm ghost" onClick={() => setOpen(true)}>
          🔐 Configurar sesión del proyecto (cookies / headers para verificación automática)
        </button>
      </div>
    )
  }

  return (
    <div className="card mt" style={{ background: 'var(--bg2)', border: '1px solid var(--border)' }}>
      <div className="row spread" style={{ marginBottom: 8 }}>
        <strong>🔐 Sesión del proyecto</strong>
        <div className="row wrap" style={{ gap: 6 }}>
          <button className="btn sm" onClick={save} disabled={saving}>
            {saving ? 'Guardando…' : '💾 Guardar sesión'}
          </button>
          <button className="btn sm ghost" onClick={() => setOpen(false)}>Cerrar</button>
        </div>
      </div>
      <p className="small muted" style={{ marginBottom: 8 }}>
        Las cookies y headers que guardes aquí se inyectan automáticamente en los comandos
        <code>curl</code> del botón <b>⚡ Verificar automáticamente</b>. Puedes usar el
        placeholder <code>&lt;COOKIES&gt;</code> en el comando del paso y se sustituirá por
        todas las cookies configuradas.
      </p>
      {loading ? <span className="spinner" /> : (
        <>
          <h4 style={{ margin: '8px 0 4px' }}>🍪 Cookies</h4>
          {Object.keys(cookies).length === 0 && <div className="small muted">Sin cookies configuradas.</div>}
          {Object.entries(cookies).map(([k, v]) => (
            <div key={k} className="row" style={{ gap: 6, marginBottom: 4 }}>
              <code style={{ fontSize: 12, minWidth: 120 }}>{k}</code>
              <span className="small muted grow" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{String(v)}</span>
              <button className="btn sm ghost danger" onClick={() => removeCookie(k)}>✕</button>
            </div>
          ))}
          <div className="row" style={{ gap: 6, marginBottom: 10 }}>
            <input placeholder="nombre (ej. session)" value={newCookieKey}
              onChange={(e) => setNewCookieKey(e.target.value)} style={{ maxWidth: 160 }} />
            <input placeholder="valor de la cookie" value={newCookieVal}
              onChange={(e) => setNewCookieVal(e.target.value)} />
            <button className="btn sm" onClick={addCookie}>＋ Añadir cookie</button>
          </div>

          <h4 style={{ margin: '8px 0 4px' }}>📋 Headers personalizados</h4>
          {Object.keys(headers).length === 0 && <div className="small muted">Sin headers configurados.</div>}
          {Object.entries(headers).map(([k, v]) => (
            <div key={k} className="row" style={{ gap: 6, marginBottom: 4 }}>
              <code style={{ fontSize: 12, minWidth: 120 }}>{k}</code>
              <span className="small muted grow" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{String(v)}</span>
              <button className="btn sm ghost danger" onClick={() => removeHeader(k)}>✕</button>
            </div>
          ))}
          <div className="row" style={{ gap: 6 }}>
            <input placeholder="cabecera (ej. X-Custom-Header)" value={newHeaderKey}
              onChange={(e) => setNewHeaderKey(e.target.value)} style={{ maxWidth: 200 }} />
            <input placeholder="valor" value={newHeaderVal}
              onChange={(e) => setNewHeaderVal(e.target.value)} />
            <button className="btn sm" onClick={addHeader}>＋ Añadir header</button>
          </div>
          <p className="small muted" style={{ marginTop: 8 }}>
            Arriba hay <b>{Object.keys(cookies).length}</b> cookies y <b>{Object.keys(headers).length}</b> headers configurados.
            No guardes aquí contraseñas de terceros ni tokens ajenos: solo tus cuentas de prueba.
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
            <span>🤖 Pipeline automático tras cada escaneo (análisis JS + revisión de código OWASP + triaje)</span>
          </label>
        </>
      )}
    </div>
  )
}
