import React, { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { Badge, Empty, Modal, Spinner, copyToClipboard } from './ui'

const LIMIT = 100

const STATUSES = [
  ['', 'Todos los estados'],
  ['2xx', '2xx éxito'],
  ['3xx', '3xx redirección'],
  ['4xx', '4xx cliente'],
  ['5xx', '5xx servidor'],
]

function statusKind(code) {
  if (!code) return 'err'
  if (code >= 400) return 'err'
  if (code >= 300) return 'warn'
  return 'ok'
}

function hostOf(url) {
  try { return new URL(url).host } catch { return '' }
}

function shortTime(value) {
  if (!value) return ''
  try { return new Date(value).toLocaleTimeString('es-ES', { hour12: false }) } catch { return '' }
}

function headersText(headers) {
  return (headers || []).map(([name, value]) => `${name}: ${value}`).join('\n')
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

function curlCommand(detail) {
  const lines = [`curl -sS -i -X ${detail.method || 'GET'} ${shellQuote(detail.url || '')}`]
  for (const [name, value] of detail.request_headers || []) {
    if (/^(content-length|proxy-)/i.test(name)) continue
    lines.push(`  -H ${shellQuote(`${name}: ${value}`)}`)
  }
  if (detail.request_body) lines.push(`  --data-raw ${shellQuote(detail.request_body)}`)
  return lines.join(' \\\n')
}

/** Grabador de tráfico del navegador autónomo (proxy MITM): lista, detalle, HAR y evidencias. */
export default function TrafficTab({ project, showToast }) {
  const [items, setItems] = useState([])
  const [total, setTotal] = useState(0)
  const [facets, setFacets] = useState({ hosts: [], accounts: [], methods: [] })
  const [filters, setFilters] = useState({ host: '', method: '', status: '', account: '', q: '' })
  const [qInput, setQInput] = useState('')
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(true)
  const [detail, setDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [findings, setFindings] = useState([])
  const [findingId, setFindingId] = useState('')
  const [evTitle, setEvTitle] = useState('')
  const [attaching, setAttaching] = useState(false)
  const [clearing, setClearing] = useState(false)

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const params = new URLSearchParams()
      for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value)
      params.set('limit', String(LIMIT))
      params.set('offset', String(offset))
      const res = await api.get(`/api/projects/${project.id}/traffic?${params.toString()}`)
      setItems(res.items || [])
      setTotal(res.total || 0)
      setFacets(res.filters || { hosts: [], accounts: [], methods: [] })
    } catch (e) {
      if (!silent) showToast(e.message, true)
    }
    if (!silent) setLoading(false)
  }, [project.id, filters, offset]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => { load() }, [load])

  useEffect(() => {
    const timer = setInterval(() => load(true), 12000)
    return () => clearInterval(timer)
  }, [load])

  useEffect(() => {
    api.get(`/api/projects/${project.id}/findings`)
      .then((rows) => setFindings(rows || []))
      .catch(() => setFindings([]))
  }, [project.id])

  const setFilter = (key, value) => {
    setFilters((prev) => ({ ...prev, [key]: value }))
    setOffset(0)
  }

  const applySearch = (e) => {
    e?.preventDefault()
    setFilters((prev) => ({ ...prev, q: qInput.trim() }))
    setOffset(0)
  }

  const resetFilters = () => {
    setQInput('')
    setFilters({ host: '', method: '', status: '', account: '', q: '' })
    setOffset(0)
  }

  const openDetail = async (item) => {
    setDetail({ ...item })
    setDetailLoading(true)
    setFindingId('')
    setEvTitle('')
    try {
      setDetail(await api.get(`/api/projects/${project.id}/traffic/${item.id}`))
    } catch (e) {
      showToast(e.message, true)
      setDetail(null)
    }
    setDetailLoading(false)
  }

  const copy = async (text, label) => {
    const ok = await copyToClipboard(text || '')
    showToast(ok ? `${label} copiado ✓` : 'No se pudo copiar', !ok)
  }

  const attach = async () => {
    if (!findingId) return showToast('Elige un hallazgo primero', true)
    setAttaching(true)
    try {
      await api.post(`/api/projects/${project.id}/traffic/${detail.id}/evidence`, {
        finding_id: findingId,
        title: evTitle.trim(),
      })
      showToast('Evidencia adjuntada al hallazgo ✓')
      setFindingId('')
      setEvTitle('')
    } catch (e) { showToast(e.message, true) }
    setAttaching(false)
  }

  const clear = async () => {
    if (!window.confirm('¿Vaciar todo el tráfico capturado de este proyecto? No se borran hallazgos ni sesiones.')) return
    setClearing(true)
    try {
      const res = await api.del(`/api/projects/${project.id}/traffic`)
      showToast(`Tráfico eliminado: ${res.deleted} peticiones`)
      setDetail(null)
      setQInput('')
      setFilters({ host: '', method: '', status: '', account: '', q: '' })
      setOffset(0)
    } catch (e) { showToast(e.message, true) }
    setClearing(false)
  }

  return (
    <div id="traffic-section">
      <div className="alert info">
        <strong>🌐 Grabador de tráfico (proxy del navegador):</strong> cada petición y respuesta
        in-scope que hace el navegador autónomo queda aquí con sus cabeceras, cuerpos y tiempos.
        Filtra, inspecciona, expórtalo en HAR o adjunta una petición como evidencia de un hallazgo.
      </div>

      <div className="card" style={{ marginBottom: 12 }}>
        <form className="row wrap" onSubmit={applySearch} style={{ gap: 8, alignItems: 'flex-end' }}>
          <div style={{ minWidth: 140, flex: '0 1 180px' }}>
            <label style={{ marginTop: 0 }}>Host</label>
            <select value={filters.host} onChange={(e) => setFilter('host', e.target.value)}>
              <option value="">Todos</option>
              {(facets.hosts || []).map((h) => <option key={h} value={h}>{h}</option>)}
            </select>
          </div>
          <div style={{ minWidth: 105, flex: '0 1 130px' }}>
            <label style={{ marginTop: 0 }}>Método</label>
            <select value={filters.method} onChange={(e) => setFilter('method', e.target.value)}>
              <option value="">Todos</option>
              {(facets.methods || []).map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </div>
          <div style={{ minWidth: 105, flex: '0 1 130px' }}>
            <label style={{ marginTop: 0 }}>Cuenta</label>
            <select value={filters.account} onChange={(e) => setFilter('account', e.target.value)}>
              <option value="">Todas</option>
              {(facets.accounts || []).map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </div>
          <div style={{ minWidth: 135, flex: '0 1 160px' }}>
            <label style={{ marginTop: 0 }}>Estado</label>
            <select value={filters.status} onChange={(e) => setFilter('status', e.target.value)}>
              {STATUSES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </div>
          <div className="grow" style={{ minWidth: 180 }}>
            <label style={{ marginTop: 0 }}>Buscar en URL o cuerpo</label>
            <input value={qInput} onChange={(e) => setQInput(e.target.value)}
              placeholder="p. ej. /api/pedido, token…" />
          </div>
          <button className="btn sm" type="submit">🔍 Filtrar</button>
          <button className="btn sm ghost" type="button" onClick={resetFilters}>Limpiar filtros</button>
        </form>
      </div>

      <div className="row spread wrap" style={{ marginBottom: 12, gap: 8 }}>
        <div className="small muted">
          <strong>{total}</strong> peticiones capturadas
          {total > 0 && ` · mostrando ${offset + 1}–${Math.min(offset + LIMIT, total)}`}
          {' · '}se actualiza cada 12 s
        </div>
        <div className="row wrap" style={{ gap: 6 }}>
          <button className="btn sm" onClick={() => load(false)}>🔄 Actualizar</button>
          <a className="btn sm" href={`/api/projects/${project.id}/traffic/export?format=har`} target="_blank" rel="noreferrer">⬇️ Exportar HAR</a>
          <a className="btn sm" href={`/api/projects/${project.id}/traffic/export?format=json`} target="_blank" rel="noreferrer">⬇️ JSON</a>
          <button className="btn sm danger" onClick={clear} disabled={clearing || total === 0}>
            {clearing ? 'Limpiando…' : '🧹 Vaciar tráfico'}
          </button>
        </div>
      </div>

      {loading ? (
        <div className="mt"><Spinner /> Cargando tráfico…</div>
      ) : items.length === 0 ? (
        <Empty icon="🌐">
          <strong>Sin tráfico capturado todavía</strong>
          <p className="small muted" style={{ marginTop: 6 }}>
            Lanza un escaneo con la fase «Navegador autónomo» (o configura las cuentas A/B y usa
            el descubrimiento automático). El proxy del navegador guardará aquí cada petición
            dentro del scope con cabeceras y cuerpos.
          </p>
        </Empty>
      ) : (
        <div className="card" style={{ padding: 0, overflowX: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>#</th><th>Hora</th><th>Cuenta</th><th>Método</th><th>Estado</th>
                <th>URL</th><th>Tipo</th><th>Tamaño</th><th>Duración</th>
              </tr>
            </thead>
            <tbody>
              {items.map((it) => (
                <tr key={it.id} className="clickable" onClick={() => openDetail(it)}>
                  <td className="mono small muted">#{it.num}</td>
                  <td className="small muted" style={{ whiteSpace: 'nowrap' }}>{shortTime(it.created_at)}</td>
                  <td><Badge kind="mut">{it.account || '—'}</Badge></td>
                  <td>
                    <Badge kind={it.method === 'GET' ? 'ok' : ['POST', 'PUT', 'PATCH', 'DELETE'].includes(it.method) ? 'warn' : 'mut'}>
                      {it.method}
                    </Badge>
                  </td>
                  <td><Badge kind={statusKind(it.status)}>{it.status || '—'}</Badge></td>
                  <td className="mono small" style={{ maxWidth: 420 }}>
                    <div className="ellipsis" title={it.url}>{it.url}</div>
                    {it.error && <div className="small" style={{ color: 'var(--danger)' }}>{it.error}</div>}
                  </td>
                  <td className="small muted">{(it.content_type || '').split(';')[0] || '—'}</td>
                  <td className="small muted" style={{ whiteSpace: 'nowrap' }}>{it.size != null ? `${it.size} B` : '—'}</td>
                  <td className="small muted" style={{ whiteSpace: 'nowrap' }}>{it.duration_ms ? `${it.duration_ms} ms` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {total > LIMIT && (
        <div className="row spread mt">
          <button className="btn sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>← Anterior</button>
          <span className="small muted">Página {Math.floor(offset / LIMIT) + 1} de {Math.ceil(total / LIMIT)}</span>
          <button className="btn sm" disabled={offset + LIMIT >= total} onClick={() => setOffset(offset + LIMIT)}>Siguiente →</button>
        </div>
      )}

      {detail && (
        <Modal wide title={`Petición #${detail.num} · ${detail.method || ''} ${hostOf(detail.url) || ''}`}
          onClose={() => setDetail(null)}>
          {detailLoading ? (
            <div><Spinner /> Cargando detalle…</div>
          ) : (
            <>
              <div className="row wrap" style={{ gap: 6, marginBottom: 8 }}>
                <Badge kind={statusKind(detail.status)}>{detail.status || 'sin respuesta'}</Badge>
                <Badge kind="mut">{detail.method}</Badge>
                <Badge kind="platform">cuenta {detail.account || '—'}</Badge>
                {detail.duration_ms != null && <span className="small muted">{detail.duration_ms} ms</span>}
                {detail.size != null && <span className="small muted">{detail.size} B</span>}
                {detail.created_at && <span className="small muted">{detail.created_at}</span>}
              </div>
              <div className="row wrap" style={{ gap: 6, marginBottom: 10 }}>
                <code className="mono small grow" style={{ overflowWrap: 'anywhere' }}>{detail.url}</code>
                <button className="btn sm" onClick={() => copy(detail.url, 'URL')}>⧉ Copiar URL</button>
                <button className="btn sm" onClick={() => copy(curlCommand(detail), 'Comando cURL')}>⧉ Copiar como cURL</button>
              </div>
              {detail.error && <div className="alert err">{detail.error}</div>}

              <div className="card" style={{ background: 'var(--bg2)', marginBottom: 10 }}>
                <div className="row wrap" style={{ gap: 8, alignItems: 'flex-end' }}>
                  <div className="grow" style={{ minWidth: 180 }}>
                    <label style={{ marginTop: 0 }}>Adjuntar como evidencia a un hallazgo</label>
                    <select value={findingId} onChange={(e) => setFindingId(e.target.value)}>
                      <option value="">Elige un hallazgo…</option>
                      {findings.map((f) => (
                        <option key={f.id} value={f.id}>{(f.severity || 'info').toUpperCase()} · {f.title}</option>
                      ))}
                    </select>
                  </div>
                  <div className="grow" style={{ minWidth: 160 }}>
                    <label style={{ marginTop: 0 }}>Título (opcional)</label>
                    <input value={evTitle} onChange={(e) => setEvTitle(e.target.value)} maxLength={300}
                      placeholder="p. ej. Acceso cruzado con cookie de B" />
                  </div>
                  <button className="btn sm primary" onClick={attach} disabled={!findingId || attaching}>
                    {attaching ? 'Adjuntando…' : '📎 Adjuntar evidencia'}
                  </button>
                </div>
                {findings.length === 0 && (
                  <div className="small muted" style={{ marginTop: 6 }}>
                    Aún no hay hallazgos en este proyecto. Crea uno en 🐞 Vulnerabilidades (o deja que
                    el pipeline lo genere) y podrás adjuntar esta petición como evidencia.
                  </div>
                )}
              </div>

              <h3>Petición</h3>
              <pre className="code">{`${detail.method} ${detail.url}\n${headersText(detail.request_headers)}`
                + (detail.request_body ? `\n\n${detail.request_body}` : '')}</pre>
              <h3 style={{ marginTop: 12 }}>Respuesta {detail.status ? `· ${detail.status}` : ''}</h3>
              <pre className="code">{`HTTP/1.1 ${detail.status || 0}\n${headersText(detail.response_headers)}`
                + (detail.body ? `\n\n${detail.body}` : '')}</pre>
              {!detail.body && (
                <div className="small muted" style={{ marginTop: 4 }}>
                  Sin cuerpo guardado (respuesta binaria, vacía o mayor de 20 KB).
                </div>
              )}
            </>
          )}
        </Modal>
      )}
    </div>
  )
}
