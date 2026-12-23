import React from 'react'
import { api } from '../api'
import { Badge, Spinner } from './ui'

const STATUS = {
  opening: ['warn', 'abriendo'], running: ['warn', 'navegando'], manual: ['warn', 'tienes el control'],
  paused: ['warn', 'en pausa'], browsing: ['warn', 'navegando'], closed: ['mut', 'cerrada'],
  interrupted: ['err', 'interrumpida'], error: ['err', 'error'], skipped: ['mut', 'omitida'],
  needs_input: ['warn', 'falta un dato'],
}

/** Live view of the autonomous browser session for a scan. */
export default function BrowserPanel({ session, onChanged, showToast, gotoTraffic }) {
  const [kind, label] = STATUS[session.status] || ['mut', session.status]
  const live = ['opening', 'running', 'manual', 'paused', 'browsing'].includes(session.status)
  const blocked = Object.entries(session.blocked || {})

  const control = async (manual) => {
    try { await api.post(`/api/browser/${session.id}/control`, { manual }); await onChanged() }
    catch (e) { showToast(e.message, true) }
  }
  const allow = async (host) => {
    try { await api.post(`/api/browser/${session.id}/external`, { host }); showToast(`Permitido ${host} en esta sesión`); await onChanged() }
    catch (e) { showToast(e.message, true) }
  }

  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div className="row spread wrap">
        <div className="row"><h2 style={{ margin: 0 }}>🌐 Navegador</h2>
          <Badge kind={kind}>{live ? <span className="pulse">{label}</span> : label}</Badge></div>
        {live && session.visible && (session.status === 'manual'
          ? <button className="btn sm primary" onClick={() => control(false)}>Devolver el control a la IA</button>
          : <button className="btn sm" onClick={() => control(true)}>🖐 Tomar el control</button>)}
      </div>
      {session.reason && <div className="alert warn mt">{session.reason}</div>}
      <div className="small muted mt">
        {session.requests_count} peticiones · {session.url || 'sin página'}
        {session.requests_count > 0 && gotoTraffic && (
          <button className="btn sm ghost" style={{ marginLeft: 8 }} onClick={gotoTraffic}>🌐 Ver tráfico</button>
        )}
      </div>

      <div className="row mt" style={{ gap: 14, alignItems: 'flex-start' }}>
        <div className="grow">
          <div className="browser-actions">
            {(session.actions || []).slice(-14).map((a) => (
              <div key={a.id} className="row" style={{ gap: 6 }}>
                <Badge kind={a.status === 'never' || a.status === 'denied' ? 'err' : 'mut'}>{a.action}</Badge>
                <span className="small grow ellipsis">{a.detail}</span>
                {a.motive && <span className="small muted ellipsis" title={a.motive}>💭 {a.motive}</span>}
              </div>
            ))}
            {live && <div className="small muted mt"><Spinner /> trabajando…</div>}
          </div>
        </div>
        {session.capture && (
          <img className="browser-shot" alt="última captura"
            src={`/api/browser/${session.id}/captures/${session.capture}`} />
        )}
      </div>

      {blocked.length > 0 && (
        <div className="alert info mt">
          <strong>Recursos de otros dominios bloqueados:</strong>
          <div className="row wrap mt" style={{ gap: 6 }}>
            {blocked.map(([host, n]) => (
              <button key={host} className="btn sm ghost" onClick={() => allow(host)}>
                permitir {host} <span className="muted">({n})</span>
              </button>
            ))}
          </div>
          <div className="small muted mt">Solo carga recursos (imágenes, estilos); la IA no navega ahí.</div>
        </div>
      )}
    </div>
  )
}
