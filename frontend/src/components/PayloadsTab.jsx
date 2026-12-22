import React, { useEffect, useState } from 'react'
import { api } from '../api'
import { Badge, CopyBtn, Spinner } from './ui'

export default function PayloadsTab({ tourFocus }) {
  const [data, setData] = useState(null)
  const [filter, setFilter] = useState('all')
  const [query, setQuery] = useState('')

  useEffect(() => {
    api.get('/api/payloads').then(setData).catch(() => setData({ categories: [], payloads: [] }))
  }, [])

  useEffect(() => {
    if (tourFocus === 'payloads') {
      const el = document.getElementById('payloads-section')
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus])

  if (!data) return <div className="mt"><Spinner /> Cargando payloads…</div>

  const q = query.trim().toLowerCase()
  const items = data.payloads.filter((p) => {
    if (filter !== 'all' && p.category !== filter) return false
    if (!q) return true
    return `${p.title} ${p.payload} ${p.where} ${p.note} ${p.category}`.toLowerCase().includes(q)
  })

  return (
    <div id="payloads-section">
      <div className="alert info">
        <strong>🧪 Galería de payloads:</strong> copia y pega estos PoC en Burp Repeater / Intruder o
        en <code>curl</code>. Son pruebas mínimas e inocuas (alert, id, sleep). Úsalos solo en
        programas autorizados y dentro del scope. Sustituye lo que va entre <code>&lt; &gt;</code>.
      </div>
      <div className="row wrap" style={{ gap: 8, marginBottom: 12 }}>
        <input className="grow" placeholder="Buscar payload, parámetro, nota…" value={query}
          onChange={(e) => setQuery(e.target.value)} style={{ maxWidth: 360 }} />
        <select value={filter} onChange={(e) => setFilter(e.target.value)} style={{ maxWidth: 280 }}>
          <option value="all">Todas las categorías ({data.payloads.length})</option>
          {data.categories.map((c) => (
            <option key={c.key} value={c.key}>{c.label} ({c.count})</option>
          ))}
        </select>
      </div>
      {items.length === 0 ? (
        <p className="muted">No hay payloads para esa búsqueda.</p>
      ) : (
        items.map((p, i) => (
          <div key={i} className="step" style={{ marginBottom: 8 }}>
            <div className="step-body" style={{ borderTop: 'none' }}>
              <div className="row spread" style={{ alignItems: 'center', marginBottom: 4 }}>
                <strong>{p.title}</strong>
                <Badge kind="platform">{data.categories.find((c) => c.key === p.category)?.label || p.category}</Badge>
              </div>
              <pre className="code" style={{ margin: '4px 0' }}>{p.payload}</pre>
              <div className="row spread">
                <span />
                <CopyBtn text={p.payload} />
              </div>
              <div className="small muted" style={{ marginTop: 4 }}><strong>Dónde:</strong> {p.where}</div>
              <div className="small" style={{ marginTop: 2 }}><strong>Qué esperar / nota:</strong> {p.note}</div>
            </div>
          </div>
        ))
      )}
    </div>
  )
}
