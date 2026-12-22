import React, { useEffect, useState } from 'react'
import { api } from '../api'
import { Badge, CopyBtn } from './ui'

/** Muestra payloads de la galería sugeridos según el título/tipo del hallazgo. */
export default function SuggestedPayloads({ finding }) {
  const [data, setData] = useState(null)
  const [open, setOpen] = useState(false)

  const text = [finding.title, finding.vuln_type, finding.description]
    .filter(Boolean).join(' ').slice(0, 600)

  useEffect(() => {
    api.get(`/api/payloads/suggest?text=${encodeURIComponent(text)}`)
      .then(setData)
      .catch(() => setData({ categories: [], payloads: [] }))
  }, [text])

  if (!data || !data.payloads || data.payloads.length === 0) return null

  return (
    <div className="card mt" style={{ background: 'var(--bg2)' }}>
      <div className="row spread" style={{ alignItems: 'center' }}>
        <h3 style={{ margin: 0 }}>🧪 Payloads sugeridos ({data.payloads.length})</h3>
        <button className="btn sm ghost" onClick={() => setOpen(!open)}>
          {open ? 'Ocultar' : 'Mostrar'}
        </button>
      </div>
      {open && (
        <div style={{ marginTop: 8 }}>
          {data.payloads.map((p, i) => (
            <div key={i} className="step" style={{ marginBottom: 8 }}>
              <div className="step-body" style={{ borderTop: 'none' }}>
                <div className="row spread" style={{ alignItems: 'center', marginBottom: 4 }}>
                  <strong>{p.title}</strong>
                  <Badge kind="platform">{p.category}</Badge>
                </div>
                <pre className="code" style={{ margin: '4px 0' }}>{p.payload}</pre>
                <div className="row spread"><span /><CopyBtn text={p.payload} /></div>
                <div className="small muted" style={{ marginTop: 4 }}><strong>Dónde:</strong> {p.where}</div>
                <div className="small" style={{ marginTop: 2 }}><strong>Qué esperar:</strong> {p.note}</div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
