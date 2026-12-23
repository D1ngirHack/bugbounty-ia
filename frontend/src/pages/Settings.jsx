import React, { useEffect, useState } from 'react'
import { api, PLATFORMS } from '../api'
import { Badge, Spinner, useToast } from '../components/ui'

// Marcador que envía el backend en lugar de una API key ya guardada (llm.API_KEY_MASK).
const KEY_MASK = '••••••••'

const RULE_PLATFORMS = [...PLATFORMS.filter((p) => p !== 'otro'), 'otro']

const PROVIDERS_API = [
  ['openai', 'OpenAI (GPT)', 'API key · GPT-4o y familia'],
  ['anthropic', 'Anthropic (Claude)', 'API key · modelos Claude'],
  ['ollama', 'Ollama (local)', 'Local y gratuito · sin API key'],
]
const PROVIDERS_CLI = [
  ['claude_cli', 'Claude (CLI)', 'Tu suscripción vía `claude`'],
  ['codex_cli', 'Codex · ChatGPT (CLI)', 'Tu cuenta vía `codex`'],
  ['gemini_cli', 'Gemini (CLI)', 'Tu cuenta Google vía `gemini`'],
]
const GRID_PROVIDERS = { display: 'grid', gridTemplateColumns: 'repeat(auto-fill,minmax(200px,1fr))', gap: 10 }

export default function Settings() {
  const [s, setS] = useState(null)
  const [loadError, setLoadError] = useState('')
  const [tools, setTools] = useState([])
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState(null)
  const [ollamaModels, setOllamaModels] = useState([])
  const [ollamaMsg, setOllamaMsg] = useState(null)
  const [loadingModels, setLoadingModels] = useState(false)
  const [rulePlatform, setRulePlatform] = useState('secur0')
  const [toast, showToast] = useToast()

  useEffect(() => {
    api.get('/api/settings').then(setS).catch((e) => setLoadError(e.message))
    api.get('/api/tools').then(setTools)
  }, [])

  if (loadError) return (
    <div className="settings-page">
      <h1>Ajustes</h1>
      <div role="alert" className="alert err">{loadError}</div>
      <button className="btn" onClick={() => window.location.reload()}>Volver a intentar</button>
    </div>
  )
  if (!s) return <div><span className="spinner" /> Cargando ajustes…</div>

  const set = (patch) => setS({ ...s, ...patch })
  const setProvider = (patch) => set({ [s.provider]: { ...s[s.provider], ...patch } })
  const isCli = ['claude_cli', 'codex_cli', 'gemini_cli'].includes(s.provider)
  const rules = (s.platform_rules && s.platform_rules[rulePlatform]) || {}
  const setRule = (patch) => set({
    platform_rules: { ...(s.platform_rules || {}), [rulePlatform]: { ...rules, ...patch } },
  })

  const save = async () => {
    try {
      const saved = await api.put('/api/settings', s)
      setS(saved)
      showToast('Ajustes guardados ✓')
    } catch (e) { showToast(e.message, true) }
  }

  const test = async () => {
    setTesting(true)
    setTestResult(null)
    try {
      await api.put('/api/settings', s)
      setTestResult(await api.post('/api/settings/test'))
    } catch (e) { setTestResult({ ok: false, error: e.message }) }
    setTesting(false)
  }

  const detectModels = async () => {
    setLoadingModels(true)
    setOllamaMsg(null)
    setOllamaModels([])
    try {
      const base = (s.ollama.base_url || 'http://localhost:11434').trim()
      const res = await api.get(`/api/settings/ollama/models?base_url=${encodeURIComponent(base)}`)
      if (res.ok) {
        const models = res.models || []
        setOllamaModels(models)
        if (models.length === 0) {
          setOllamaMsg({ kind: 'err', text: 'Ollama está en marcha pero no hay modelos descargados. Ejecuta por ejemplo: ollama pull qwen2.5:3b' })
        } else {
          setOllamaMsg({ kind: 'ok', text: `${models.length} modelo${models.length === 1 ? '' : 's'} detectado${models.length === 1 ? '' : 's'} en Ollama` })
        }
      } else {
        setOllamaMsg({ kind: 'err', text: res.error || 'No se pudo consultar Ollama' })
      }
    } catch (e) { setOllamaMsg({ kind: 'err', text: e.message }) }
    setLoadingModels(false)
  }

  const installed = tools.filter((t) => t.installed).length

  return (
    <div className="settings-page">
      {toast}
      <h1>Ajustes</h1>
      <div className="page-sub">Proveedor de IA, ejecución de herramientas y datos del investigador.</div>

      <div className="card">
        <h2>🧠 Proveedor de IA</h2>
        <div className="prov-group-label">Con API key o en local</div>
        <div style={GRID_PROVIDERS}>
          {PROVIDERS_API.map(([id, label, sub]) => (
            <div key={id} className={`check${s.provider === id ? ' on' : ''}`} onClick={() => set({ provider: id })}>
              <input type="radio" readOnly checked={s.provider === id} />
              <div><div className="check-title">{label}</div>
                <div className="check-sub">{sub}</div></div>
            </div>
          ))}
        </div>
        <div className="prov-group-label">Con tu suscripción (CLI, sin API key)</div>
        <div style={GRID_PROVIDERS}>
          {PROVIDERS_CLI.map(([id, label, sub]) => (
            <div key={id} className={`check${s.provider === id ? ' on' : ''}`} onClick={() => set({ provider: id })}>
              <input type="radio" readOnly checked={s.provider === id} />
              <div><div className="check-title">{label}</div>
                <div className="check-sub">{sub}</div></div>
            </div>
          ))}
        </div>

        {isCli ? (
          <>
            <label>Comando del CLI</label>
            <input className="mono" value={s[s.provider].command || ''}
              onChange={(e) => setProvider({ command: e.target.value })}
              placeholder="claude -p --output-format text" />
            <label>Modelo (opcional)</label>
            <input className="mono" value={s[s.provider].model || ''}
              placeholder="déjalo vacío para el modelo por defecto del CLI"
              onChange={(e) => setProvider({ model: e.target.value })} />
            <div className="alert info" style={{ lineHeight: 1.55 }}>
              <strong>🔑 Usar tu suscripción (sin API key)</strong>
              <p style={{ margin: '6px 0' }}>
                La plataforma ejecuta el CLI ya instalado y con tu sesión iniciada, y le pasa el
                prompt. El prompt se envía por la entrada estándar salvo que el comando incluya el
                token <code>{'{prompt}'}</code>; usa <code>{'{model}'}</code> para insertar el modelo.
              </p>
              <ul style={{ margin: '4px 0 6px 18px', padding: 0 }}>
                <li><strong>Claude:</strong> instala/inicia sesión con <code>claude</code>. Comando:
                  <code>claude -p --output-format text</code> (modelo: <code>claude -p --output-format text --model {'{model}'}</code>).</li>
                <li><strong>Codex (ChatGPT):</strong> <code>codex login</code>. Comando:
                  <code>codex exec</code> (añade <code>{'{prompt}'}</code> al final si tu versión no lee stdin).</li>
                <li><strong>Gemini:</strong> inicia sesión con <code>gemini</code>. Comando:
                  <code>gemini -p {'{prompt}'}</code> (modelo: <code>gemini -m {'{model}'} -p {'{prompt}'}</code>).</li>
              </ul>
              <span className="small">
                El backend debe correr con tu mismo usuario para reutilizar la sesión del CLI
                (<code>~/.claude</code>, <code>~/.codex</code>, <code>~/.gemini</code>). Pulsa
                <strong> Probar conexión</strong> para validar el comando.
              </span>
            </div>
          </>
        ) : (
          <>
            {s.provider !== 'ollama' && (
              <>
                <label htmlFor="provider-key">API Key</label>
                <input id="provider-key" type="password" autoComplete="new-password" value={s[s.provider].api_key} placeholder={s.provider === 'openai' ? 'sk-…' : 'sk-ant-…'}
                  onChange={(e) => setProvider({
                    api_key: s[s.provider].api_key === KEY_MASK ? e.target.value.replaceAll('•', '') : e.target.value,
                  })} />
              </>
            )}
            <div className="row" style={{ gap: 12 }}>
              <div className="grow">
                <label>Modelo</label>
                <input value={s[s.provider].model} onChange={(e) => setProvider({ model: e.target.value })} />
              </div>
              <div className="grow">
                <label>Base URL</label>
                <input value={s[s.provider].base_url} onChange={(e) => setProvider({ base_url: e.target.value })}
                  placeholder={s.provider === 'ollama' ? 'http://localhost:11434' : ''} />
              </div>
            </div>
          </>
        )}
        {s.provider === 'ollama' && (
          <>
            <div className="row wrap mt" style={{ gap: 8 }}>
              <button type="button" className="btn sm" onClick={detectModels} disabled={loadingModels}>
                {loadingModels ? <><span className="spinner" /> Consultando…</> : '🔍 Detectar modelos instalados'}
              </button>
              {ollamaMsg && (ollamaMsg.kind === 'ok'
                ? <Badge kind="ok">{ollamaMsg.text}</Badge>
                : <span className="small" style={{ color: 'var(--danger)' }}>✗ {ollamaMsg.text}</span>)}
            </div>
            {ollamaModels.length > 0 && (
              <div className="row wrap mt" style={{ gap: 6 }}>
                <span className="small muted">Modelos en tu Ollama (clic para usar):</span>
                {ollamaModels.map((m) => (
                  <button key={m.name} type="button"
                    className={`btn sm${s.ollama.model === m.name ? ' primary' : ''}`}
                    title={m.size ? `${(m.size / 1e9).toFixed(1)} GB · ${m.parameter_size || '?'} · ${m.quantization || ''}` : 'modelo cloud'}
                    onClick={() => setProvider({ model: m.name })}>
                    <span className="mono">{m.name}</span>
                    {m.parameter_size ? ` · ${m.parameter_size}` : ''}{m.cloud ? ' · ☁' : ''}
                  </button>
                ))}
              </div>
            )}
            <div className="alert info" style={{ lineHeight: 1.55 }}>
              <strong>🦙 Cómo lanzar Ollama con Qwen o cualquier modelo gratuito</strong>
              <ol style={{ margin: '6px 0 4px 18px', padding: 0 }}>
                <li><strong>Instala Ollama:</strong> en Linux <code>curl -fsSL https://ollama.com/install.sh | sh</code>;
                  en Windows/macOS, descarga el instalador de <code>https://ollama.com/download</code>.</li>
                <li><strong>Arranca el servicio:</strong> tras instalar suele quedar activo; si no, ejecuta
                  <code>ollama serve</code> en una terminal y comprueba con <code>curl http://localhost:11434/api/tags</code>.</li>
                <li><strong>Descarga un modelo gratuito</strong> del catálogo (<code>https://ollama.com/library</code>)
                  con <code>ollama pull NOMBRE</code>. Ejemplos:</li>
              </ol>
              <pre className="code" style={{ margin: '6px 0 8px' }}>{`# Qwen: 3b va bien en CPU (2 GB); 7b/8b mejor con GPU o 16 GB RAM
ollama pull qwen2.5:3b        # ligero y rápido
ollama pull qwen2.5:7b        # más calidad
ollama pull qwen3:8b          # última generación Qwen (razonamiento)

# Cualquier otro modelo gratuito del catálogo
ollama pull llama3.2:3b
ollama pull gemma3:4b
ollama pull mistral
ollama pull deepseek-r1:7b
ollama pull qwen2.5-coder:7b  # código

ollama list                   # ver modelos descargados
ollama ps                     # ver modelos cargados en memoria`}</pre>
              <ol start={4} style={{ margin: '4px 0 4px 18px', padding: 0 }}>
                <li><strong>Configura esta pantalla:</strong> proveedor <em>Ollama (local)</em>, Base URL
                  <code>http://localhost:11434</code> (sin <code>/v1</code>), Modelo = nombre exacto de
                  <code>ollama list</code> (p. ej. <code>qwen2.5:3b</code>) y pulsa <strong>Probar conexión</strong>.</li>
              </ol>
              <span className="small">
                Ollama usa el modelo cargado en memoria y lo descarga solo si está en <code>ollama list</code>.
                Si no tienes GPU, empieza por modelos de 3–4B (los de 7B+ funcionan en CPU pero tardan más).
                Los modelos locales son gratis e ilimitados; los marcados <code>:cloud</code> se ejecutan en
                los servidores de Ollama y requieren iniciar sesión con <code>ollama signin</code>.
              </span>
            </div>
          </>
        )}
        <div className="row mt">
          <button className="btn" onClick={test} disabled={testing}>
            {testing ? <><span className="spinner" /> Probando…</> : '🔌 Probar conexión'}
          </button>
          {testResult && (testResult.ok
            ? <Badge kind="ok">Conexión OK</Badge>
            : <span className="small" style={{ color: 'var(--danger)' }}>✗ {testResult.error}</span>)}
        </div>
        {testing && s.provider === 'ollama' && (
          <div className="small muted mt">
            Cargando el modelo en Ollama… la primera prueba puede tardar 20–40 s en CPU; las siguientes
            son rápidas porque el modelo queda cargado en memoria.
          </div>
        )}
        <div className="alert info">
          Sin IA configurada la app sigue funcionando: usa una metodología integrada de bug bounty
          y genera las guías de ejecución manual. La IA añade planificación inteligente y análisis de resultados.
        </div>
      </div>

      <div className="card mt">
        <h2>⚡ Ejecución de herramientas (modo híbrido)</h2>
        <div className={`check${s.auto_execute ? ' on' : ''}`} onClick={() => set({ auto_execute: !s.auto_execute })}>
          <input type="checkbox" readOnly checked={s.auto_execute} />
          <div>
            <div className="check-title">Ejecutar automáticamente las herramientas instaladas</div>
            <div className="check-sub">
              Si la herramienta existe en el sistema (p. ej. Kali Linux), se ejecuta sola dentro del scope.
              Si no, se genera una guía manual paso a paso.
            </div>
          </div>
        </div>
        <div className="row" style={{ gap: 12 }}>
          <div className="grow">
            <label>Timeout por comando (segundos)</label>
            <input type="number" value={s.command_timeout}
              onChange={(e) => set({ command_timeout: parseInt(e.target.value) || 300 })} />
          </div>
          <div className="grow">
            <label>Tu apodo / handle (aparece en la portada del PDF)</label>
            <input value={s.author} placeholder="d1ngirhack"
              onChange={(e) => set({ author: e.target.value })} />
          </div>
        </div>
      </div>

      <BrowserInstall s={s} set={set} showToast={showToast} />
      <SandboxCard s={s} set={set} showToast={showToast} />

      <div className="card mt">
        <h2>📋 Reglas del programa por plataforma</h2>
        <div className="page-sub" style={{ marginTop: -4 }}>
          Define aquí los <strong>requisitos de participación</strong> de cada plataforma (alias de
          email, User-Agent y cabeceras obligatorias, reglas extra). Cuando un proyecto use esa
          plataforma, la IA aplicará estas reglas automáticamente en todas las pruebas, comandos y
          guías. Usa <code>[username]</code> y lo sustituirá por tu apodo.
        </div>
        <label>Plataforma</label>
        <select value={rulePlatform} onChange={(e) => setRulePlatform(e.target.value)}>
          {RULE_PLATFORMS.map((pl) => <option key={pl} value={pl}>{pl}</option>)}
        </select>
        <div className="row" style={{ gap: 12 }}>
          <div className="grow">
            <label>Tu usuario / handle en esta plataforma</label>
            <input value={rules.username || ''} placeholder="d1ngirhack"
              onChange={(e) => setRule({ username: e.target.value })} />
          </div>
          <div className="grow">
            <label>Email / alias para cuentas de prueba</label>
            <input className="mono" value={rules.email || ''} placeholder="[alias]@imnotahacker.com"
              onChange={(e) => setRule({ email: e.target.value })} />
          </div>
        </div>
        <label>User-Agent obligatorio</label>
        <input className="mono" value={rules.user_agent || ''}
          placeholder="Secur0-[username]-[user-agent]"
          onChange={(e) => setRule({ user_agent: e.target.value })} />
        <label>Cabeceras HTTP obligatorias (una por línea: <code>Nombre: valor</code>)</label>
        <textarea className="mono" rows={2} value={rules.headers || ''}
          placeholder={'X-Secur0-Username: [username]'}
          onChange={(e) => setRule({ headers: e.target.value })} />
        <label>Otras reglas de participación (texto libre)</label>
        <textarea rows={2} value={rules.extra || ''}
          placeholder="p. ej. no probar fuera de horario, no automatizar escaneos agresivos…"
          onChange={(e) => setRule({ extra: e.target.value })} />
        <div className="alert info" style={{ lineHeight: 1.55 }}>
          <strong>Ejemplo (Secur0):</strong> Email <code>[alias]@imnotahacker.com</code> ·
          User-Agent <code>Secur0-[username]-[user-agent]</code> · Cabecera
          <code>X-Secur0-Username: [username]</code>. La IA añadirá el User-Agent y las cabeceras a
          cada <code>curl</code>/<code>httpx</code>/<code>nuclei</code> y te indicará en las guías
          cómo ponerlas en Burp (Proxy &gt; Match and Replace). Pulsa <strong>Guardar ajustes</strong>.
        </div>
      </div>

      <div className="card mt">
        <div className="row spread">
          <h2>🧰 Herramientas detectadas</h2>
          <Badge kind={installed > 0 ? 'ok' : 'warn'}>{installed}/{tools.length} instaladas</Badge>
        </div>
        {installed === 0 && (
          <div className="alert info">
            No se ha detectado ninguna herramienta en este sistema. La app funcionará en <strong>modo guiado</strong>.
            Para ejecución automática, ejecuta el backend en <strong>Kali Linux</strong> (o WSL2 con Kali).
          </div>
        )}
        <table>
          <thead><tr><th>Herramienta</th><th>Fase</th><th>Estado</th><th>Instalación</th></tr></thead>
          <tbody>
            {tools.map((t) => (
              <tr key={t.name}>
                <td className="mono">{t.name}</td>
                <td className="muted">{t.phase}</td>
                <td>{t.installed ? <Badge kind="ok">instalada</Badge> : <Badge kind="mut">manual</Badge>}</td>
                <td className="small muted">{t.install}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <McpCard showToast={showToast} />
      <NotifyCard showToast={showToast} />

      <div className="mt2">
        <button className="btn primary" onClick={save}>💾 Guardar ajustes</button>
      </div>
    </div>
  )
}


function SandboxCard({ s, set, showToast }) {
  const [status, setStatus] = React.useState(null)
  const [error, setError] = React.useState('')
  const [building, setBuilding] = React.useState(false)
  const [buildOut, setBuildOut] = React.useState('')
  const load = React.useCallback(() => {
    setError('')
    api.get('/api/sandbox/status')
      .then(setStatus)
      .catch((e) => setError(e.message))
  }, [])
  React.useEffect(() => { load() }, [load])

  const build = async () => {
    setBuilding(true)
    setBuildOut('')
    try {
      const res = await api.post('/api/sandbox/build')
      setBuildOut(res.output || '')
      if (res.ok) showToast('Imagen Docker construida ✓')
      else showToast('La construcción de la imagen falló', true)
      load()
    } catch (e) { showToast(e.message, true) }
    setBuilding(false)
  }

  const docker = status?.docker
  const bwrap = status?.bwrap
  return (
    <div className="card mt">
      <div className="row spread wrap">
        <h2>🧱 Sandbox de ejecución</h2>
        <button className="btn sm" type="button" onClick={load}>🔄 Comprobar</button>
      </div>
      <div className="page-sub" style={{ marginTop: -4 }}>
        Aísla cada herramienta lanzada por la IA. En modo Docker se ejecuta en un contenedor efímero
        sin privilegios (raíz de solo lectura, solo la carpeta de la tarea montada en <code>/work</code>);
        con bubblewrap se usa <code>bwrap</code> con la raíz de solo lectura.
      </div>
      <div className={`check${s.sandbox ? ' on' : ''}`} onClick={() => set({ sandbox: !s.sandbox })}>
        <input type="checkbox" readOnly checked={Boolean(s.sandbox)} />
        <div>
          <div className="check-title">Ejecutar las herramientas dentro de la sandbox</div>
          <div className="check-sub">
            Si la sandbox elegida no está disponible, el paso queda en manual y no se ejecuta sin aislar.
          </div>
        </div>
      </div>
      <label htmlFor="sandbox-mode">Modo de sandbox</label>
      <select id="sandbox-mode" value={s.sandbox_mode || 'auto'}
        onChange={(e) => set({ sandbox_mode: e.target.value })}>
        <option value="auto">Automático (Docker → bubblewrap)</option>
        <option value="docker">Docker (obligatorio)</option>
        <option value="bwrap">bubblewrap (bwrap)</option>
      </select>
      {error && <div className="alert err">No se pudo consultar la sandbox: {error}</div>}
      {status && (
        <div className="row wrap mt" style={{ gap: 8 }}>
          <Badge kind={docker?.available ? 'ok' : 'warn'}>
            🐳 Docker: {docker?.installed
              ? (docker.daemon ? (docker.available ? 'listo' : 'daemon OK') : 'daemon no responde')
              : 'no instalado'}
          </Badge>
          <Badge kind={docker?.image_present ? 'ok' : 'mut'}>
            📦 Imagen {status.image || 'bugbounty-ai-tools'}: {docker?.image_present ? 'presente' : 'ausente'}
          </Badge>
          <Badge kind={bwrap?.installed ? 'ok' : 'mut'}>
            🧊 bubblewrap: {bwrap?.installed ? bwrap.path : 'no instalado'}
          </Badge>
        </div>
      )}
      {status?.docker?.detail && (
        <div className="small muted mt">{status.docker.detail}</div>
      )}
      <div className="row wrap mt" style={{ gap: 8 }}>
        <button className="btn sm" type="button" onClick={build}
          disabled={building || !docker?.installed}>
          {building ? <><Spinner /> Construyendo imagen…</> : '🐳 Construir imagen de herramientas'}
        </button>
        <span className="small muted">
          Equivalente a <code>docker build -t bugbounty-ai-tools backend/sandbox</code>.
        </span>
      </div>
      {buildOut && <pre className="code" style={{ fontSize: 11, maxHeight: 220, overflow: 'auto' }}>{buildOut}</pre>}
    </div>
  )
}


function parseHeaders(text) {
  const out = {}
  for (const line of String(text || '').split(new RegExp('\\r?\\n'))) {
    const idx = line.indexOf(':')
    if (idx > 0) out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim()
  }
  return out
}

function headersToText(headers) {
  if (!headers) return ''
  if (typeof headers === 'string') return headers
  return Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n')
}

const EMPTY_MCP = { name: '', url: '', token: '', headers: '' }

function McpCard({ showToast }) {
  const [servers, setServers] = React.useState(null)
  const [form, setForm] = React.useState(EMPTY_MCP)
  const [editing, setEditing] = React.useState(false)
  const [busy, setBusy] = React.useState(false)
  const [probing, setProbing] = React.useState('')
  const [toolResults, setToolResults] = React.useState({})

  const load = React.useCallback(() => {
    api.get('/api/mcp/servers').then((rows) => setServers(rows || [])).catch((e) => {
      setServers([])
      showToast(e.message, true)
    })
  }, [showToast])
  React.useEffect(() => { load() }, [load])

  const reset = () => { setForm(EMPTY_MCP); setEditing(false) }

  const saveServer = async (e) => {
    e?.preventDefault()
    if (!form.name.trim() || !form.url.trim()) return showToast('Indica nombre y URL del servidor MCP', true)
    setBusy(true)
    try {
      await api.post('/api/mcp/servers', {
        name: form.name.trim(), url: form.url.trim(), token: form.token,
        headers: parseHeaders(form.headers),
      })
      showToast('Servidor MCP guardado ✓')
      reset()
      load()
    } catch (err) { showToast(err.message, true) }
    setBusy(false)
  }

  const editServer = (server) => {
    setEditing(true)
    setForm({ name: server.name, url: server.url || '', token: '', headers: headersToText(server.headers) })
  }

  const removeServer = async (name) => {
    setBusy(true)
    try {
      await api.del(`/api/mcp/servers/${encodeURIComponent(name)}`)
      showToast('Servidor MCP eliminado ✓')
      if (form.name === name) reset()
      setToolResults((prev) => { const next = { ...prev }; delete next[name]; return next })
      load()
    } catch (err) { showToast(err.message, true) }
    setBusy(false)
  }

  const probe = async (name) => {
    setProbing(name)
    try {
      const res = await api.get(`/api/mcp/${encodeURIComponent(name)}/tools`)
      setToolResults((prev) => ({ ...prev, [name]: res.tools || [] }))
      showToast(`Herramientas de ${name} consultadas ✓`)
    } catch (err) { showToast(err.message, true) }
    setProbing('')
  }

  return (
    <div className="card mt">
      <h2>🧩 Servidores MCP</h2>
      <div className="page-sub" style={{ marginTop: -4 }}>
        Conecta servidores MCP por HTTP/SSE (JSON-RPC 2.0) para listar y llamar sus herramientas.
        El token y las cabeceras se guardan con la configuración privada y nunca se muestran de vuelta.
      </div>
      <form onSubmit={saveServer}>
        <div className="row wrap" style={{ gap: 12 }}>
          <div className="grow">
            <label htmlFor="mcp-name">Nombre del servidor MCP</label>
            <input id="mcp-name" value={form.name} disabled={editing}
              placeholder="p. ej. burp, browser, notas"
              onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </div>
          <div className="grow">
            <label htmlFor="mcp-url">URL del servidor MCP</label>
            <input id="mcp-url" className="mono" value={form.url}
              placeholder="http://127.0.0.1:9000/mcp"
              onChange={(e) => setForm({ ...form, url: e.target.value })} />
          </div>
        </div>
        <label htmlFor="mcp-token">Token (opcional)</label>
        <input id="mcp-token" type="password" autoComplete="new-password" value={form.token}
          placeholder={editing ? 'dejar vacío para conservar el token guardado' : 'Bearer token'}
          onChange={(e) => setForm({ ...form, token: e.target.value })} />
        <label htmlFor="mcp-headers">Cabeceras (una por línea: <code>Nombre: valor</code>)</label>
        <textarea id="mcp-headers" className="mono" rows={2} value={form.headers}
          placeholder="X-API-Key: valor" onChange={(e) => setForm({ ...form, headers: e.target.value })} />
        <div className="row wrap mt" style={{ gap: 8 }}>
          <button className="btn sm primary" type="submit" disabled={busy}>
            {busy ? <><Spinner /> Guardando…</> : editing ? '💾 Guardar cambios del servidor MCP' : '＋ Añadir servidor MCP'}
          </button>
          {editing && <button className="btn sm ghost" type="button" onClick={reset}>Cancelar edición</button>}
        </div>
      </form>

      <div className="mt" style={{ marginTop: 14 }}>
        {!servers ? <div><Spinner /> Cargando servidores MCP…</div> : servers.length === 0 ? (
          <div className="small muted">Aún no hay servidores MCP configurados.</div>
        ) : servers.map((server) => (
          <div key={server.name} className="step" style={{ marginBottom: 8 }}>
            <div className="step-body" style={{ borderTop: 'none' }}>
              <div className="row spread wrap" style={{ alignItems: 'center', gap: 8 }}>
                <span className="row wrap" style={{ gap: 6, alignItems: 'center' }}>
                  <strong>{server.name}</strong>
                  <span className="small mono muted">{server.url}</span>
                  <Badge kind={server.has_token ? 'ok' : 'mut'}>
                    {server.has_token ? 'token configurado' : 'sin token'}
                  </Badge>
                </span>
                <span className="row wrap" style={{ gap: 6 }}>
                  <button className="btn sm" type="button" onClick={() => probe(server.name)}
                    disabled={probing === server.name}>
                    {probing === server.name ? <Spinner /> : '🔌 Probar herramientas'}
                  </button>
                  <button className="btn sm" type="button" onClick={() => editServer(server)}>✏️ Editar</button>
                  <button className="btn sm ghost danger" type="button" onClick={() => removeServer(server.name)}
                    disabled={busy}>Eliminar</button>
                </span>
              </div>
              {toolResults[server.name] && (
                <div className="small" style={{ marginTop: 6 }}>
                  {toolResults[server.name].length === 0 ? 'El servidor no devolvió herramientas.' : (
                    <>Herramientas ({toolResults[server.name].length}):{' '}
                      {toolResults[server.name].map((t) => (
                        <Badge key={t.name || t} kind="platform">{t.name || String(t)}</Badge>
                      ))}
                    </>
                  )}
                </div>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}


function NotifyCard({ showToast }) {
  const [url, setUrl] = React.useState('')
  const [configured, setConfigured] = React.useState(false)
  const [loaded, setLoaded] = React.useState(false)
  const [busy, setBusy] = React.useState(false)
  const [testing, setTesting] = React.useState(false)

  React.useEffect(() => {
    api.get('/api/settings/notifications').then((res) => {
      setUrl(res.webhook_url || '')
      setConfigured(Boolean(res.configured))
    }).catch((e) => showToast(e.message, true)).finally(() => setLoaded(true))
  }, [showToast])

  const save = async () => {
    setBusy(true)
    try {
      const res = await api.post('/api/settings/notifications', { webhook_url: url.trim() })
      setUrl(res.webhook_url || '')
      setConfigured(Boolean(res.configured))
      showToast(res.configured ? 'Webhook guardado ✓' : 'Webhook desactivado')
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }

  const test = async () => {
    setTesting(true)
    try {
      await api.post('/api/notifications/test')
      showToast('Notificación de prueba enviada ✓')
    } catch (e) { showToast(e.message, true) }
    setTesting(false)
  }

  if (!loaded) return <div className="card mt"><Spinner /> Cargando notificaciones…</div>
  return (
    <div className="card mt">
      <div className="row spread wrap">
        <h2>🔔 Notificaciones por webhook</h2>
        <Badge kind={configured ? 'ok' : 'mut'}>{configured ? 'configurado' : 'sin configurar'}</Badge>
      </div>
      <div className="page-sub" style={{ marginTop: -4 }}>
        Recibe un POST JSON cuando se crea un hallazgo, se pide una aprobación humana o termina un
        escaneo. La URL se guarda cifrada con la configuración privada cuando hay clave.
      </div>
      <label htmlFor="webhook-url">URL del webhook</label>
      <input id="webhook-url" className="mono" value={url}
        placeholder="https://hooks.example.com/servicio"
        onChange={(e) => setUrl(e.target.value)} />
      <div className="row wrap mt" style={{ gap: 8 }}>
        <button className="btn sm primary" type="button" onClick={save} disabled={busy}>
          {busy ? <><Spinner /> Guardando…</> : '💾 Guardar webhook'}
        </button>
        <button className="btn sm" type="button" onClick={test} disabled={testing || !configured}>
          {testing ? <><Spinner /> Enviando…</> : '📨 Enviar notificación de prueba'}
        </button>
      </div>
    </div>
  )
}


function BrowserInstall({ s, set, showToast }) {
  const [status, setStatus] = React.useState(null)
  const [busy, setBusy] = React.useState(false)
  const load = React.useCallback(() => api.get('/api/browser/status').then(setStatus).catch(() => {}), [])
  React.useEffect(() => { load() }, [load])

  const install = async () => {
    if (!confirm('Se descargará el entorno del navegador (unos 230 MB, más Chromium si no lo tienes). ¿Continuar?')) return
    setBusy(true)
    try { setStatus(await api.post('/api/browser/install')); showToast('Navegador instalado ✓') }
    catch (e) { showToast(e.message, true) }
    setBusy(false)
  }

  return (
    <div className="card mt">
      <h2>🌐 Navegador autónomo (opcional)</h2>
      <div className="page-sub" style={{ marginTop: -4 }}>
        Deja que la IA navegue la web del programa y pruebe accesos entre cuentas, con control de scope en
        cada petición y pidiéndote permiso antes de enviar nada. Si no lo instalas, el resto de la app
        funciona igual.
      </div>
      {status && (status.installed
        ? <div className="alert ok">Instalado ✓ {status.size_mb ? `(${status.size_mb} MB)` : ''} ·
            {status.chromium ? ' Chromium disponible' : ' falta Chromium'} ·
            {status.can_show_window ? ' con ventana' : ' sin pantalla (solo capturas)'}</div>
        : <div className="alert info">Aún no está instalado.</div>)}
      <div className="row" style={{ gap: 12 }}>
        <div className="grow">
          <label>Correo para las cuentas de prueba (se usa como tú+alias@dominio)</label>
          <input value={s.test_email || ''} placeholder="pruebas@tucorreo.com"
            onChange={(e) => set({ test_email: e.target.value })} />
        </div>
      </div>
      <div className="row" style={{ gap: 12 }}>
        <div className="grow">
          <label>Máximo de acciones por sesión</label>
          <input type="number" value={s.browser_max_actions ?? 60}
            onChange={(e) => set({ browser_max_actions: parseInt(e.target.value) || 60 })} />
        </div>
        <div className="grow">
          <label>Máximo de minutos por sesión</label>
          <input type="number" value={s.browser_max_minutes ?? 30}
            onChange={(e) => set({ browser_max_minutes: parseInt(e.target.value) || 30 })} />
        </div>
      </div>
      <button className="btn primary mt" onClick={install} disabled={busy}>
        {busy ? <Spinner /> : status?.installed ? 'Reinstalar / reparar' : 'Instalar navegador'}
      </button>
    </div>
  )
}
