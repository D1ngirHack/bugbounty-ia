import React, { useState } from 'react'
import { api } from '../api'
import { Badge, Spinner } from './ui'

export default function CodeTab({ project, onChanged, showToast }) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)

  const repos = (project.in_scope || []).filter(
    (e) => (e.type || '').toLowerCase() === 'other' &&
      /(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)\//i.test(e.value || ''))

  const run = async () => {
    setBusy(true)
    try {
      const res = await api.post(`/api/projects/${project.id}/code-review`)
      setResult(res)
      showToast(`Análisis de código: ${res.candidates || 0} candidatos, ${res.created || 0} hallazgos nuevos ✓`)
      onChanged?.()
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }

  return (
    <div id="code-section">
      <div className="alert info">
        <strong>🧑‍💻 Revisión de código (OWASP Top 10):</strong> analiza los repositorios
        declarados como <b>Otro activo</b> en el scope (solo lectura): clona el repo in-scope y busca
        patrones de A01–A10, secretos y configuración insegura. Crea hallazgos borrador listos para
        revisar.
      </div>
      {repos.length === 0 ? (
        <div className="alert warn">
          En el scope no hay ningún repositorio de código como <b>Otro activo</b>
          (p. ej. <code>github.com/usuario/repo</code>). Añádelo en 🎯 Scope para poder analizarlo.
        </div>
      ) : (
        <div className="card">
          <div className="small muted" style={{ marginBottom: 8 }}>
            Repositorios in-scope:
            <ul style={{ margin: '4px 0 0 18px' }}>
              {repos.map((r, i) => <li key={i}><code>{r.value}</code></li>)}
            </ul>
          </div>
          <button className="btn primary" onClick={run} disabled={busy}>
            {busy ? <><Spinner /> Analizando repositorio…</> : '🔎 Analizar código (OWASP Top 10)'}
          </button>
        </div>
      )}
      {result && (
        <div className="card mt" style={{ background: 'var(--bg2)' }}>
          <div className="row spread wrap">
            <strong>Resultado: {result.files_scanned} ficheros · {result.candidates} candidatos · {result.created} hallazgos creados</strong>
            <span>{result.owasp?.map((o) => <Badge key={o} kind="platform">{o}</Badge>)}</span>
          </div>
          {result.findings?.length > 0 ? (
            <div className="mt">
              {result.findings.map((f, i) => (
                <div key={i} className="step" style={{ marginBottom: 6 }}>
                  <div className="step-body" style={{ borderTop: 'none' }}>
                    <div className="row wrap" style={{ gap: 6, alignItems: 'center' }}>
                      <Badge kind={f.severity === 'high' ? 'err' : f.severity === 'medium' ? 'warn' : 'mut'}>{f.severity}</Badge>
                      <Badge kind="platform">{f.owasp}</Badge>
                      <strong>{f.title}</strong>
                    </div>
                    <div className="small muted" style={{ marginTop: 2 }}>
                      {f.file}{f.line ? `:${f.line}` : ''}
                    </div>
                    {f.evidence && <pre className="code" style={{ marginTop: 4 }}>{f.evidence}</pre>}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="small muted mt">No se encontraron patrones de riesgo en el repositorio.</p>
          )}
        </div>
      )}
    </div>
  )
}
