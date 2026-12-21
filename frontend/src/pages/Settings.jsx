import React, { useEffect, useState } from 'react'
import { api, PLATFORMS } from '../api'
import { Badge, Spinner, useToast } from '../components/ui'

// Marcador que envía el backend en lugar de una API key ya guardada (llm.API_KEY_MASK).
const KEY_MASK = '••••••••'

const RULE_PLATFORMS = PLATFORMS.filter((p) => p !== 'otro')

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

      <div className="mt2">
        <button className="btn primary" onClick={save}>💾 Guardar ajustes</button>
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
