import React, { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { Badge, Empty, Spinner } from './ui'

export default function CoverageTab({ project, tourFocus }) {
  const [data, setData] = useState(null)
  const [autoBusy, setAutoBusy] = useState(false)
  const [autoRes, setAutoRes] = useState(null)

  const load = useCallback(() => {
    api.get(`/api/projects/${project.id}/coverage`).then(setData).catch(() => setData(null))
  }, [project.id])

  const runAuto = async () => {
    setAutoBusy(true)
    try {
      const res = await api.post(`/api/projects/${project.id}/auto-discover`)
      setAutoRes(res)
      load()
    } catch (e) { alert(e.message) }
    setAutoBusy(false)
  }

  useEffect(() => { load() }, [load])
  useEffect(() => {
    if (tourFocus === 'coverage') {
      const el = document.getElementById('coverage-section')
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus])

  if (!data) return <div className="mt"><Spinner /> Cargando cobertura…</div>
  const s = data.summary || {}
  const stats = [
    ['Activos', s.assets], ['Hallazgos', s.findings], ['Verificados', s.findings_verified],
    ['Alta/Crítica', s.findings_high_critical], ['Hipótesis', s.hypotheses],
    ['Confirmadas', s.hypotheses_confirmed], ['Evidencias', s.evidence], ['Retests', s.retests],
  ]

  return (
    <div id="coverage-section">
      <div className="alert info">
        <strong>📊 Cobertura y bitácora:</strong> resumen del trabajo por activo (hallazgos,
        hipótesis y verificaciones) y registro de eventos recientes. Exporta los resultados en
        JSON, Markdown o CSV desde los botones de abajo.
      </div>

      <div className="row wrap" style={{ gap: 8, marginBottom: 12 }}>
        <button className="btn sm primary" onClick={runAuto} disabled={autoBusy}>
          {autoBusy ? '⏳ Descubriendo…' : '🚀 Descubrimiento automático'}
        </button>
        <a className="btn sm" href={`/api/projects/${project.id}/export?format=markdown`} target="_blank" rel="noreferrer">⬇️ Exportar Markdown</a>
        <a className="btn sm" href={`/api/projects/${project.id}/export?format=json`} target="_blank" rel="noreferrer">⬇️ Exportar JSON</a>
        <a className="btn sm" href={`/api/projects/${project.id}/export?format=csv`} target="_blank" rel="noreferrer">⬇️ Exportar CSV</a>
        <button className="btn sm ghost" onClick={load}>🔄 Actualizar</button>
      </div>

      {autoRes && (
        <div className="alert ok" style={{ marginBottom: 10 }}>
          <strong>🚀 Descubrimiento automático:</strong>{' '}
          JS: {(autoRes.result?.js?.endpoints || []).length} endpoints,{' '}
          {autoRes.result?.js?.hypotheses_created || 0} hipótesis ·{' '}
          Código: {autoRes.result?.code?.created || 0} hallazgos nuevos ·{' '}
          Auto-probe: {autoRes.result?.autoprobe?.findings_created || 0} hallazgos ·{' '}
          Triage: {autoRes.triage?.created ?? 0} hipótesis nuevas
          {(autoRes.result?.js?.skipped) && ' · JS omitido (sin URLs .js en scope)'}
          {(autoRes.result?.code?.skipped) && ' · Código omitido (sin repositorio en scope)'}
          {(autoRes.result?.autoprobe?.findings || []).length > 0 && (
            <div className="small" style={{ marginTop: 4 }}>
              Hallazgos auto-probe: {(autoRes.result.autoprobe.findings || []).map((f) => f.title).join(' · ')}
            </div>
          )}
        </div>
      )}
      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(120px, 1fr))', gap: 8, marginBottom: 14 }}>
        {stats.map(([label, val]) => (
          <div key={label} className="card stat">
            <div className="stat-num">{val ?? 0}</div>
            <div className="stat-label">{label}</div>
          </div>
        ))}
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>🎯 Cobertura por activo</h2>
        {data.assets.length === 0 ? <Empty icon="🎯">Sin activos en el scope.</Empty> : (
          <table>
            <thead><tr>
              <th>Activo</th><th>Hallazgos</th><th>Verificados</th><th>Hipótesis</th>
              <th>Confirmadas</th><th>Descartadas</th><th>Checklists</th>
            </tr></thead>
            <tbody>
              {data.assets.map((a) => (
                <tr key={a.asset}>
                  <td className="mono small">{a.asset}</td>
                  <td>{a.findings}</td>
                  <td>{a.verified}</td>
                  <td>{a.hypotheses}</td>
                  <td>{a.hypotheses_confirmed}</td>
                  <td>{a.hypotheses_discarded}</td>
                  <td>{a.checklists}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card mt">
        <h2 style={{ marginTop: 0 }}>🧾 Bitácora de exploración</h2>
        {data.log.length === 0 ? <p className="small muted">Sin eventos registrados todavía.</p> : (
          <table>
            <thead><tr><th>Fecha</th><th>Acción</th><th>Estado</th><th>Detalle</th></tr></thead>
            <tbody>
              {data.log.map((ev) => (
                <tr key={ev.id}>
                  <td className="small mono">{ev.created_at}</td>
                  <td><Badge kind="platform">{ev.action}</Badge></td>
                  <td className="small">{ev.status}</td>
                  <td className="small muted">{(ev.detail || '').slice(0, 160)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
