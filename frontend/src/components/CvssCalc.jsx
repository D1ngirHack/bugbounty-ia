import React, { useMemo, useState } from 'react'
import { Badge } from './ui'

const ORDER = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']
const KEYS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']
const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
}
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } }
const ALLOWED = {
  AV: ['N', 'A', 'L', 'P'], AC: ['L', 'H'], PR: ['N', 'L', 'H'], UI: ['N', 'R'],
  S: ['U', 'C'], C: ['H', 'L', 'N'], I: ['H', 'L', 'N'], A: ['H', 'L', 'N'],
}
const OPTIONS = {
  AV: [['N', 'Red'], ['A', 'Red adyacente'], ['L', 'Local'], ['P', 'Físico']],
  AC: [['L', 'Baja'], ['H', 'Alta']],
  PR: [['N', 'Ninguno'], ['L', 'Bajo'], ['H', 'Alto']],
  UI: [['N', 'Ninguna'], ['R', 'Requerida']],
  S: [['U', 'Sin cambios'], ['C', 'Cambiado']],
  C: [['H', 'Alto'], ['L', 'Bajo'], ['N', 'Ninguno']],
  I: [['H', 'Alto'], ['L', 'Bajo'], ['N', 'Ninguno']],
  A: [['H', 'Alto'], ['L', 'Bajo'], ['N', 'Ninguno']],
}
const NAMES = {
  AV: 'Vector de ataque', AC: 'Complejidad', PR: 'Privilegios requeridos', UI: 'Interacción de usuario',
  S: 'Alcance', C: 'Confidencialidad', I: 'Integridad', A: 'Disponibilidad',
}
export const DEFAULT_CVSS_VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N'

function roundup(x) {
  const i = Math.round(x * 100000)
  if (i % 10000 === 0) return i / 100000
  return (Math.floor(i / 10000) + 1) / 10
}

export function parseVector(vector) {
  const raw = (vector || '').trim().toUpperCase()
  if (!/^CVSS:3\.[01]\//.test(raw)) return { valid: false, error: 'Debe empezar por CVSS:3.1/' }
  const values = {}
  for (const part of raw.replace(/^CVSS:3\.[01]\//, '').split('/')) {
    const [k, v] = part.split(':')
    if (!k || !v || !ALLOWED[k] || !ALLOWED[k].includes(v) || values[k]) {
      return { valid: false, error: `Componente inválido: ${part}` }
    }
    values[k] = v
  }
  const missing = ORDER.filter((k) => !values[k])
  if (missing.length) return { valid: false, error: `Faltan: ${missing.join(', ')}` }
  return { valid: true, values, vector: 'CVSS:3.1/' + ORDER.map((k) => `${k}:${values[k]}`).join('/') }
}

export function calculateCvss(vector) {
  const parsed = parseVector(vector)
  if (!parsed.valid) return parsed
  const v = parsed.values
  const changed = v.S === 'C'
  const c = WEIGHTS.CIA[v.C], i = WEIGHTS.CIA[v.I], a = WEIGHTS.CIA[v.A]
  const iss = 1 - (1 - c) * (1 - i) * (1 - a)
  let impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss
  if (impact < 0) impact = 0
  const exploitability = 8.22 * WEIGHTS.AV[v.AV] * WEIGHTS.AC[v.AC]
    * PR[changed ? 'C' : 'U'][v.PR] * WEIGHTS.UI[v.UI]
  let score = 0
  if (impact > 0) {
    score = changed
      ? roundup(Math.min(1.08 * (impact + exploitability), 10))
      : roundup(Math.min(impact + exploitability, 10))
  }
  const severity = score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium'
    : score >= 0.1 ? 'low' : 'info'
  const weights = {
    AV: WEIGHTS.AV[v.AV], AC: WEIGHTS.AC[v.AC], PR: PR[changed ? 'C' : 'U'][v.PR],
    UI: WEIGHTS.UI[v.UI], S: changed ? 1 : 0, C: c, I: i, A: a,
  }
  return {
    valid: true, vector: parsed.vector, values: v, score, severity, changed,
    iss: Number(iss.toFixed(4)), impact: Number(impact.toFixed(4)),
    exploitability: Number(exploitability.toFixed(4)),
    metrics: ORDER.map((k) => ({
      code: k, name: NAMES[k], value: v[k],
      label: (OPTIONS[k].find(([val]) => val === v[k]) || ['', v[k]])[1],
      weight: weights[k],
    })),
  }
}

export function buildVector(values) {
  return 'CVSS:3.1/' + ORDER.map((k) => `${k}:${values[k] || 'N'}`).join('/')
}

export default function CvssCalc({ value, onApply }) {
  const initial = parseVector(value) || parseVector(DEFAULT_CVSS_VECTOR)
  const [rawVector, setRawVector] = useState(initial.valid ? initial.vector : DEFAULT_CVSS_VECTOR)
  const [text, setText] = useState(rawVector)
  const result = useMemo(() => calculateCvss(rawVector), [rawVector])

  const setMetric = (key, val) => {
    const base = parseVector(rawVector).valid ? parseVector(rawVector).values : parseVector(DEFAULT_CVSS_VECTOR).values
    const next = buildVector({ ...base, [key]: val })
    setRawVector(next)
    setText(next)
  }

  const onText = (val) => {
    setText(val)
    const parsed = parseVector(val)
    if (parsed.valid) setRawVector(parsed.vector)
  }

  const apply = () => {
    if (!result.valid) return
    onApply({
      cvss: String(result.score.toFixed(1)),
      severity: result.severity === 'info' ? 'info' : result.severity,
      cvss_vector: result.vector,
    })
  }

  return (
    <div className="card" style={{ background: 'var(--bg2)', marginTop: 12 }}>
      <div className="row spread wrap">
        <h3 style={{ margin: 0 }}>🧮 Calculadora CVSS v3.1</h3>
        {result.valid && (
          <div className="row">
            <Badge kind="mut">CVSS {result.score.toFixed(1)}</Badge>
            <Badge kind={`sev-${result.severity}`}>{result.severity}</Badge>
          </div>
        )}
      </div>
      <p className="small muted" style={{ margin: '6px 0 10px' }}>
        Ajusta las métricas o pega un vector del programa. Pulsa «Aplicar» para fijar la puntuación,
        la severidad y el vector que se mostrarán con su desglose en el PDF.
      </p>
      <div className="cvss-grid">
        {KEYS.map((k) => (
          <div key={k}>
            <label style={{ marginTop: 0 }}>{NAMES[k]}</label>
            <select value={result.valid ? result.values[k] : ''} onChange={(e) => setMetric(k, e.target.value)}>
              {OPTIONS[k].map(([v, l]) => <option key={v} value={v}>{v} — {l}</option>)}
            </select>
          </div>
        ))}
      </div>
      <label>Vector CVSS</label>
      <input className="mono" value={text} onChange={(e) => onText(e.target.value)} />
      {!result.valid && <div className="alert err" style={{ marginTop: 8 }}>{result.error}</div>}
      {result.valid && (
        <div className="small muted" style={{ marginTop: 8 }}>
          ISS {result.iss} · Impacto {result.impact} · Explotabilidad {result.exploitability}
          {' '}· Fórmula: {result.changed ? '1.08 × (Impacto + Explotabilidad)' : 'Impacto + Explotabilidad'}
        </div>
      )}
      <div className="row mt">
        <button type="button" className="btn sm primary" onClick={apply} disabled={!result.valid}>
          Aplicar puntuación y severidad
        </button>
        <button type="button" className="btn sm ghost" onClick={() => {
          setRawVector(DEFAULT_CVSS_VECTOR); setText(DEFAULT_CVSS_VECTOR)
        }}>Restablecer</button>
      </div>
    </div>
  )
}
