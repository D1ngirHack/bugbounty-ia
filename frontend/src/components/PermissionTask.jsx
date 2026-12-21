import React, { useState } from 'react'
import { api } from '../api'
import { Spinner } from './ui'

/** The browser wants to send something. The person decides before it leaves the machine. */
export default function PermissionTask({ permission, onDone, showToast }) {
  const [busy, setBusy] = useState('')
  const req = permission.request || {}

  const answer = async (choice) => {
    setBusy(choice)
    try {
      await api.post(`/api/browser/permissions/${permission.id}`, { choice })
      showToast(choice === 'no' ? 'Rechazado' : 'Permitido')
      await onDone()
    } catch (e) { showToast(e.message, true) }
    setBusy('')
  }

  return (
    <div>
      <h3>La IA quiere enviar algo a {req.url ? new URL(req.url).host : 'la web'}</h3>
      {permission.count > 1 && <div className="small muted">Hay {permission.count} peticiones iguales esperando.</div>}
      <div className="alert warn task-why">
        <div><strong>Cuenta</strong> {permission.account || 'sin sesión'}</div>
        <div className="mono small" style={{ wordBreak: 'break-all' }}><strong>{req.method}</strong> {req.url}</div>
      </div>
      {(req.fields || []).length > 0 && (
        <table className="perm-fields"><tbody>
          {req.fields.map((f, i) => (
            <tr key={i}><td className="muted">{f.name}</td><td className="mono">{f.value}</td></tr>
          ))}
        </tbody></table>
      )}
      {req.note && <p className="small muted">⚠️ {req.note}</p>}
      <div className="row wrap mt" style={{ gap: 8 }}>
        <button className="btn primary" disabled={busy} onClick={() => answer('once')}>
          {busy === 'once' ? <Spinner /> : 'Permitir una vez'}
        </button>
        <button className="btn" disabled={busy} onClick={() => answer('session')}>
          {busy === 'session' ? <Spinner /> : 'Permitir este tipo en esta sesión'}
        </button>
        <button className="btn ghost danger" disabled={busy} onClick={() => answer('no')}>
          {busy === 'no' ? <Spinner /> : 'No'}
        </button>
      </div>
      <p className="small muted mt">«Este tipo» cubre peticiones iguales (mismo destino y forma), nunca pagos ni borrados.</p>
    </div>
  )
}
