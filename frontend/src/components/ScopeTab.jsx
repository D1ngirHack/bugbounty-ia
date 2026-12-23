import React, { useState, useEffect } from 'react'
import { api } from '../api'
import { Badge } from './ui'

const TYPES = [
  ['domain', 'Dominio'], ['wildcard', 'Wildcard (*.dominio)'], ['url', 'URL'],
  ['ip', 'IP'], ['cidr', 'Rango CIDR'], ['other', 'Otro activo'],
]

function EntryList({ entries, onChange, placeholder }) {
  const set = (i, patch) => onChange(entries.map((e, j) => (j === i ? { ...e, ...patch } : e)))
  return (
    <div>
      {entries.map((e, i) => (
        <div key={i} className="scope-entry">
          <select value={e.type} onChange={(ev) => set(i, { type: ev.target.value })}>
            {TYPES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <input className="val mono" value={e.value} placeholder={placeholder}
            onChange={(ev) => set(i, { value: ev.target.value })} />
          <button className="btn sm ghost danger" onClick={() => onChange(entries.filter((_, j) => j !== i))}>✕</button>
        </div>
      ))}
      <button className="btn sm" onClick={() => onChange([...entries, { type: 'wildcard', value: '', note: '' }])}>
        ＋ Añadir activo
      </button>
    </div>
  )
}

function mergeEntries(existing, incoming) {
  const seen = new Set(existing.map((e) => (e.value || '').trim().toLowerCase()))
  const out = [...existing]
  for (const entry of incoming || []) {
    const value = (entry.value || '').trim()
    const key = value.toLowerCase()
    if (value && !seen.has(key)) {
      seen.add(key)
      out.push({ type: entry.type || 'domain', value, note: entry.note || '' })
    }
  }
  return out
}

function requirementBadge(item) {
  if (item.severity === 'ok') return <Badge kind="ok">✓ Configurado</Badge>
  if (item.severity === 'warn') return <Badge kind="warn">⚠️ Revisar</Badge>
  if (item.severity === 'info') return <Badge kind="mut">ℹ️ Nota</Badge>
  return <Badge kind="err">Falta configurar</Badge>
}

function RequirementsCard({ requirements, applying, onApply, project }) {
  if (!requirements) return null
  const items = requirements.checklist?.items || []
  if (!items.length && !requirements.checked) return null
  const missing = items.filter((i) => i.configured === false)
  const needApply = missing.some((i) => ['email', 'user_agent', 'headers', 'rate_limit'].includes(i.key))
  const part = requirements.participation || {}
  const canApply = Boolean(part.email || part.user_agent || part.headers || part.rate_limit)
  const appliesTo = requirements.applies_to || project.platform || 'otro'
  const detected = requirements.platform || ''
  return (
    <div className="card mt" id="requirements-card">
      <div className="row spread wrap">
        <h2>⚙️ Configuración que debes revisar para este programa</h2>
        {items.length > 0 && (missing.length === 0
          ? <Badge kind="ok">✓ Todo configurado</Badge>
          : <Badge kind="warn">{missing.length} sin configurar</Badge>)}
      </div>
      {!items.length ? (
        <p className="small muted" style={{ marginBottom: 0 }}>
          No se han detectado requisitos de correo, User-Agent ni cabeceras en el texto pegado.
          Si el programa los exige, revísalos en las reglas del scope o en Ajustes → Reglas del
          programa por plataforma.
        </p>
      ) : (
        <>
          <div className="page-sub" style={{ marginTop: -4 }}>
            Requisitos de participación detectados en el texto del programa. Se aplican a las reglas
            de la plataforma <strong>{appliesTo}</strong>
            {detected && detected !== appliesTo ? <> (el texto parece de <strong>{detected}</strong>)</> : null}
            ; la app los usa en todas las pruebas, comandos y guías.
          </div>
          <div>
            {items.map((item) => (
              <div key={item.key} style={{
                border: '1px solid var(--border)', borderRadius: 8, padding: '8px 10px', marginBottom: 8,
              }}>
                <div className="row spread wrap" style={{ gap: 6, alignItems: 'center' }}>
                  <strong>{item.label}</strong>
                  {requirementBadge(item)}
                </div>
                {item.severity === 'info' ? (
                  <div className="small" style={{ marginTop: 4 }}>{item.wanted}</div>
                ) : item.wanted && (
                  <div className="small" style={{ marginTop: 4 }}>
                    Pide: <code className="mono">{item.wanted}</code>
                  </div>
                )}
                {item.current && (
                  <div className="small muted" style={{ marginTop: 2 }}>
                    Tienes: <code className="mono">{item.current}</code>
                  </div>
                )}
                {item.hint && <div className="small muted" style={{ marginTop: 2 }}>{item.hint}</div>}
              </div>
            ))}
          </div>
          <div className="row wrap" style={{ gap: 8, marginTop: 8 }}>
            {canApply && needApply && (
              <button className="btn primary sm" type="button" onClick={onApply} disabled={applying}>
                {applying ? 'Aplicando…' : '💾 Aplicar configuración detectada'}
              </button>
            )}
            <a className="btn sm ghost" href="#/settings">⚙️ Abrir Ajustes</a>
          </div>
          <p className="small muted" style={{ marginTop: 6, marginBottom: 0 }}>
            «Aplicar» guarda el email, el User-Agent y las cabeceras en las reglas de la plataforma
            y ajusta el límite de peticiones si el programa lo indica. Tu apodo y el correo de las
            cuentas de prueba se configuran en Ajustes.
          </p>
        </>
      )}
    </div>
  )
}

export default function ScopeTab({ project, onSaved, showToast, tourFocus, onSectionDone }) {
  useEffect(() => {
    if (tourFocus === 'scope') {
      const el = document.getElementById('scope-section')
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [tourFocus])
  const [form, setForm] = useState({
    name: project.name, platform: project.platform, program_url: project.program_url,
    description: project.description, report_language: project.report_language,
    in_scope: project.in_scope, out_scope: project.out_scope, rules: project.rules,
    rate_limit: project.rate_limit || 10,
  })
  const [target, setTarget] = useState('')
  const [verdict, setVerdict] = useState(null)
  const [saving, setSaving] = useState(false)
  const [rawScope, setRawScope] = useState('')
  const [parsing, setParsing] = useState(false)
  const [requirements, setRequirements] = useState(null)
  const [applyingRequirements, setApplyingRequirements] = useState(false)
  const fileInput = React.useRef(null)

  const loadScopeFile = async (event) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    if (file.size > 40000) return showToast('El archivo supera el máximo de 40.000 caracteres', true)
    try {
      const text = await file.text()
      if (text.length > 40000) return showToast('El archivo supera el máximo de 40.000 caracteres', true)
      setRawScope(text)
      showToast(`Archivo «${file.name}» cargado — pulsa «Extraer scope del texto»`)
    } catch (e) { showToast(`No se pudo leer el archivo: ${e.message}`, true) }
  }

  const loadRequirements = React.useCallback(() => {
    api.get(`/api/projects/${project.id}/requirements`)
      .then((res) => setRequirements({ ...res, checked: false }))
      .catch(() => {})
  }, [project.id])

  useEffect(() => { loadRequirements() }, [loadRequirements])

  const importScope = async () => {
    if (!rawScope.trim()) return showToast('Pega primero el texto del scope', true)
    setParsing(true)
    try {
      const res = await api.post('/api/projects/scope/parse', {
        text: rawScope, platform: project.platform || '', project_id: project.id,
      })
      setForm((prev) => ({
        ...prev,
        in_scope: mergeEntries(prev.in_scope, res.in_scope),
        out_scope: mergeEntries(prev.out_scope, res.out_scope),
        rules: prev.rules.trim() ? prev.rules : (res.rules || ''),
      }))
      setRequirements({
        participation: res.participation || {},
        checklist: res.checklist || { items: [], missing: [], has_requirements: false },
        platform: res.platform || '',
        applies_to: res.applies_to || project.platform || 'otro',
        checked: true,
      })
      setRawScope('')
      const reqCount = res.checklist?.items?.length || 0
      const sourceLabel = res.source === 'ai' ? 'IA' : res.source === 'structured' ? 'CSV/JSON' : 'heurístico'
      showToast(`${res.in_scope.length} in-scope y ${res.out_scope.length} out-of-scope extraídos (${sourceLabel})` +
        (reqCount ? ` · ${reqCount} requisito${reqCount === 1 ? '' : 's'} de configuración detectado${reqCount === 1 ? '' : 's'}` : '') +
        ' — revisa y guarda')
    } catch (e) { showToast(e.message, true) }
    setParsing(false)
  }

  const applyRequirements = async () => {
    const part = requirements?.participation || {}
    const payload = {
      email: part.email || '',
      user_agent: part.user_agent || '',
      headers: part.headers || '',
      rate_limit: part.rate_limit || null,
    }
    if (!payload.email && !payload.user_agent && !payload.headers && !payload.rate_limit) return
    setApplyingRequirements(true)
    try {
      const res = await api.post(`/api/projects/${project.id}/requirements/apply`, payload)
      setRequirements({
        participation: res.participation || part,
        checklist: res.checklist || requirements.checklist,
        platform: requirements.platform || '',
        applies_to: res.platform || requirements.applies_to,
        checked: true,
      })
      if (res.project?.rate_limit) setForm((prev) => ({ ...prev, rate_limit: res.project.rate_limit }))
      onSaved?.()
      showToast(`Configuración aplicada a las reglas de «${res.platform}» ✓`)
    } catch (e) { showToast(e.message, true) }
    setApplyingRequirements(false)
  }

  const cleanForm = () => ({
    ...form,
    rate_limit: Math.min(500, Math.max(1, parseInt(form.rate_limit) || 10)),
    in_scope: form.in_scope.filter((e) => e.value.trim()),
    out_scope: form.out_scope.filter((e) => e.value.trim()),
  })

  const save = async () => {
    setSaving(true)
    try {
      await api.put(`/api/projects/${project.id}`, cleanForm())
      onSaved()
      loadRequirements()
      onSectionDone?.()
      showToast('Scope guardado ✓')
    } catch (e) { showToast(e.message, true) }
    setSaving(false)
  }

  const check = async () => {
    try {
      await api.put(`/api/projects/${project.id}`, cleanForm())
      onSaved()
      setVerdict(await api.post(`/api/projects/${project.id}/scope/check`, { target }))
    } catch (e) { showToast(e.message, true) }
  }

  return (
    <div id="scope-section">
      <div className="alert info">
        Copia aquí el scope <strong>tal cual lo define el programa</strong>. El motor de scope bloquea
        automáticamente cualquier comando que apunte a un activo excluido o no incluido.
        Los wildcard <span className="mono">*.example.com</span> cubren el dominio raíz y todos sus subdominios.
        Una <strong>URL con ruta</strong> (<span className="mono">https://api.example.com/v1</span>) autoriza
        solo esa ruta, y una URL sin ruta, solo ese sitio con su protocolo y puerto.
        Los activos de tipo <strong>Otro activo</strong> (repositorios de código, apps móviles…) se
        documentan en el scope pero <strong>no autorizan escaneo de red</strong> sobre su host.
      </div>

      {project.scope_warnings?.length > 0 && (
        <div className="alert warn">
          <strong>Revisa estas entradas del scope guardado:</strong>
          <ul style={{ margin: '4px 0 0 18px' }}>
            {project.scope_warnings.map((w) => <li key={w}>{w}</li>)}
          </ul>
        </div>
      )}

      <div className="card mt">
        <h2>📥 Importar scope desde texto del programa</h2>
        <p className="small muted" style={{ marginBottom: 10 }}>
          Pega aquí el scope tal cual aparece en HackerOne, Bugcrowd, Intigriti… (incluidas las
          exclusiones y reglas) o carga un archivo <strong>.txt</strong>, el <strong>.csv de scope
          de HackerOne</strong> o el <strong>.json de scope de Burp</strong>. La IA extrae los
          activos in-scope y out-of-scope; los CSV/JSON se interpretan de forma determinista.
          Revisa el resultado y pulsa «Guardar scope». Sin IA configurada se usa un extractor heurístico.
        </p>
        <textarea rows={5} className="mono" value={rawScope} onChange={(e) => setRawScope(e.target.value)}
          placeholder={'In scope:\n*.example.com\nhttps://api.example.com/v1\nOut of scope:\nadmin.example.com'} />
        <input ref={fileInput} type="file" accept=".txt,.csv,.json,text/plain,text/csv,application/json"
          style={{ display: 'none' }} onChange={loadScopeFile} data-testid="scope-file-input" />
        <div className="row mt">
          <button className="btn" onClick={importScope} disabled={parsing || !rawScope.trim()}>
            {parsing ? 'Extrayendo…' : '🧠 Extraer scope del texto'}
          </button>
          <button className="btn sm" type="button" onClick={() => fileInput.current?.click()}>
            📎 Cargar archivo
          </button>
          <span className="small muted">No se guarda nada hasta que revises y pulses «Guardar scope».</span>
        </div>
      </div>

      <RequirementsCard requirements={requirements} applying={applyingRequirements}
        onApply={applyRequirements} project={project} />

      <div className="card mt">
        <h2>✅ In scope — lo que SÍ entra</h2>
        <EntryList entries={form.in_scope} placeholder="*.example.com"
          onChange={(in_scope) => setForm({ ...form, in_scope })} />
      </div>

      <div className="card mt">
        <h2>🚫 Out of scope — lo que NO entra</h2>
        <p className="small muted" style={{ marginBottom: 10 }}>
          Las exclusiones siempre ganan: aunque un wildcard incluya un subdominio, si está excluido se bloquea.
        </p>
        <EntryList entries={form.out_scope} placeholder="admin.example.com"
          onChange={(out_scope) => setForm({ ...form, out_scope })} />
      </div>

      <div className="card mt">
        <h2>📜 Reglas del programa</h2>
        <textarea rows={5} value={form.rules}
          placeholder={'Pega aquí las reglas: tipos de vulns aceptadas, rate limits, prohibiciones (DoS, ingeniería social…), cuentas de prueba…'}
          onChange={(e) => setForm({ ...form, rules: e.target.value })} />
        <label htmlFor="rate-limit">Máximo de peticiones por segundo</label>
        <input id="rate-limit" type="number" min="1" max="500" value={form.rate_limit} style={{ maxWidth: 160 }}
          onChange={(e) => setForm({ ...form, rate_limit: e.target.value })} />
        <p className="small muted" style={{ marginTop: 6 }}>
          La app lo aplica a todo lo que ejecuta (es una media: puede haber picos breves). Pon el límite que indique el programa; si no
          dice nada, 10 es prudente. Con un límite bajo, los escaneos largos pueden quedar a medias:
          amplía entonces el tiempo máximo en Ajustes.
        </p>
        <div className="row" style={{ gap: 12 }}>
          <div className="grow">
            <label>Idioma del reporte PDF</label>
            <select value={form.report_language} onChange={(e) => setForm({ ...form, report_language: e.target.value })}>
              <option value="en">Inglés</option>
              <option value="es">Español</option>
            </select>
          </div>
          <div className="grow">
            <label>URL del programa</label>
            <input value={form.program_url} onChange={(e) => setForm({ ...form, program_url: e.target.value })} />
          </div>
        </div>
      </div>

      <div className="card mt">
        <h2>🧪 Probar el scope</h2>
        <div className="row">
          <input className="mono" value={target} placeholder="https://sub.example.com/path"
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && target && check()} />
          <button className="btn" onClick={check} disabled={!target}>Comprobar</button>
        </div>
        {verdict && (
          <div className={`alert ${verdict.allowed ? 'ok' : 'err'}`}>
            {verdict.allowed ? '✅ PERMITIDO — ' : '⛔ BLOQUEADO — '}{verdict.reason}
          </div>
        )}
      </div>

      <div className="mt2">
        <button className="btn primary" onClick={save} disabled={saving}>
          {saving ? <span className="spinner" /> : '💾 Guardar scope y reglas'}
        </button>
      </div>
    </div>
  )
}
