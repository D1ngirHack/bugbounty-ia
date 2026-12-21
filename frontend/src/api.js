async function handle(res) {
  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try { detail = (await res.json()).detail || detail } catch { /* ignore */ }
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail))
  }
  return res.json()
}

async function req(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  return handle(res)
}

async function reqForm(path, formData) {
  const res = await fetch(path, { method: 'POST', body: formData })
  return handle(res)
}

export const api = {
  get: (p) => req('GET', p),
  post: (p, b = {}) => req('POST', p, b),
  put: (p, b) => req('PUT', p, b),
  del: (p) => req('DELETE', p),
  upload: (p, formData) => reqForm(p, formData),
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const FINDING_STATUSES = [
  ['draft', 'Borrador'], ['verified', 'Verificado'], ['reported', 'Reportado'],
  ['accepted', 'Aceptado ✓'], ['rejected', 'Rechazado'], ['duplicate', 'Duplicado'],
  ['informative', 'Informativo'],
]
export const PLATFORMS = ['hackerone', 'bugcrowd', 'intigriti', 'yeswehack', 'synack', 'secur0', 'otro']
export const PHASES = [
  ['recon', 'Reconocimiento pasivo', 'Subdominios, fingerprinting, WAF'],
  ['discovery', 'Superficie web', 'HTTP probing, crawling, URLs históricas'],
  ['js', 'JS & secretos', 'Endpoints ocultos y claves en JavaScript'],
  ['scan', 'Escaneo', 'nmap, nuclei, nikto, fuzzing de rutas'],
  ['vuln', 'Verificación dirigida', 'XSS, SQLi, parámetros (más ruidoso)'],
  ['browser', 'Navegador autónomo', 'La IA navega la web y prueba accesos entre cuentas'],
]
export const HYP_STATUSES = [
  ['open', 'Abierta'], ['investigating', 'Investigando'],
  ['confirmed', 'Confirmada ✓'], ['discarded', 'Descartada'],
]
export const HYP_CATEGORIES = {
  idor: 'IDOR / BOLA', auth: 'Autenticación', logic: 'Lógica de negocio',
  ssrf: 'SSRF / Redirect', takeover: 'Takeover / Expuesto', race: 'Race condition',
  secrets: 'Secretos', info: 'Información',
}
export const DUP_LABEL = { high: ['err', 'alto'], medium: ['warn', 'medio'], low: ['ok', 'bajo'] }
export const tasksLabel = (n) => (n === 1 ? 'Tienes 1 tarea pendiente' : `Tienes ${n} tareas pendientes`)
