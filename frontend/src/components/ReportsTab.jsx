import React, { useCallback, useEffect, useState } from 'react'
import { api, DUP_LABEL } from '../api'
import { Badge, Empty, SevBadge, Spinner } from './ui'

export default function ReportsTab({ project, showToast, tourFocus, onSectionDone }) {
  const [findings, setFindings] = useState([])
  const [selected, setSelected] = useState([])
  const [language, setLanguage] = useState(project.report_language || 'en')
  const [reports, setReports] = useState([])
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    const f = await api.get(`/api/projects/${project.id}/findings`)
    setFindings(f)
    setSelected(f.map((x) => x.id))
    setReports(await api.get(`/api/projects/${project.id}/reports`))
  }, [project.id])
  useEffect(() => { load() }, [load])

  useEffect(() => {
    if (tourFocus === 'reports') {
      const el = document.getElementById('reports-section')
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus])

  const toggle = (id) => setSelected(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id])

  const generate = async () => {
    setBusy(true)
    try {
      const r = await api.post(`/api/projects/${project.id}/report`, { finding_ids: selected, language })
      showToast(`PDF generado con ${r.findings} hallazgos ✓`)
      setReports(await api.get(`/api/projects/${project.id}/reports`))
      window.open(r.url, '_blank')
      onSectionDone?.()
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }

  return (
    <div id="reports-section">
      <div className="alert info">
        El PDF incluye portada, resumen ejecutivo con distribución de severidades, alcance y
        metodología, índice de hallazgos, <strong>cálculo CVSS v3.1 desglosado</strong> (métricas,
        subíndices y puntuación base), pasos de reproducción con la captura requerida en cada uno,
        <strong>capturas de pantalla incrustadas</strong> con pie de foto, evidencia, impacto,
        remediación, referencias y anexos. Genera el reporte final en <strong>inglés</strong> salvo
        que el programa acepte español (The Hackers Labs / Secur0 admite español).
      </div>

      {findings.length === 0 ? (
        <Empty icon="📄">No hay hallazgos que reportar todavía.</Empty>
      ) : (
        <div className="card mt">
          <div className="row spread wrap">
            <h2 style={{ margin: 0 }}>Selecciona los hallazgos a incluir</h2>
            <div className="row">
              <select value={language} style={{ width: 190 }} onChange={(e) => setLanguage(e.target.value)}>
                <option value="en">Reporte en inglés</option>
                <option value="es">Reporte en español</option>
              </select>
              <button className="btn primary" onClick={generate} disabled={busy || selected.length === 0}>
                {busy ? <><Spinner /> Generando…</> : `📄 Generar PDF (${selected.length})`}
              </button>
            </div>
          </div>
          <table className="mt">
            <thead><tr><th style={{ width: 36 }} /><th>Severidad</th><th>Título</th><th>Activo</th><th>CVSS</th><th>📸</th><th>Riesgo duplicado</th><th>Estado</th></tr></thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} className="clickable" onClick={() => toggle(f.id)}>
                  <td><input type="checkbox" style={{ width: 'auto' }} readOnly checked={selected.includes(f.id)} /></td>
                  <td><SevBadge sev={f.severity} /></td>
                  <td>{f.title}</td>
                  <td className="mono small">{f.asset}</td>
                  <td>{f.cvss ?? '—'}</td>
                  <td>{(f.screenshots || []).length || '—'}</td>
                  <td>{f.dup_risk
                    ? <Badge kind={(DUP_LABEL[f.dup_risk] || ['mut'])[0]}>{(DUP_LABEL[f.dup_risk] || ['', f.dup_risk])[1]}{f.dup_score != null ? ` · ${f.dup_score}` : ''}</Badge>
                    : <span className="muted">—</span>}</td>
                  <td className="muted small">{f.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {reports.length > 0 && (
        <div className="card mt">
          <h2>📚 Reportes generados</h2>
          <table>
            <thead><tr><th>Archivo</th><th>Tamaño</th><th /></tr></thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.file}>
                  <td className="mono small">{r.file}</td>
                  <td className="muted small">{(r.size / 1024).toFixed(1)} KB</td>
                  <td><a className="btn sm" href={r.url} target="_blank" rel="noreferrer">⬇ Descargar</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
