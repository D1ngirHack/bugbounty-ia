import React, { useEffect, useState } from 'react'

export function Badge({ kind = 'mut', children }) {
  return <span className={`badge ${kind}`}>{children}</span>
}

// Collapsible help panel ("¿Qué hago aquí?"). Uses native <details> so it needs no state.
export function HelpBox({ title = '¿Qué hago aquí?', children, open = false, tone = 'info' }) {
  return (
    <details className={`helpbox ${tone}`} open={open}>
      <summary>💡 {title}</summary>
      <div className="helpbox-body">{children}</div>
    </details>
  )
}

// Beginner Burp Suite primer — "cómo llegar" a cada sitio, paso a paso desde cero.
export function BurpPrimer() {
  return (
    <HelpBox title="🧰 Burp Suite desde cero: cómo llegar a cada sitio (guía para principiantes)">
      <h4>1) Instalar y abrir Burp</h4>
      <ol>
        <li>En Kali ya viene: menú de aplicaciones → <strong>Burp Suite Community</strong> (o
          <code> burpsuite</code> en la terminal). Si no, descárgalo de
          <code> portswigger.net/burp/communitydownload</code>.</li>
        <li>Al abrir: <strong>Next</strong> → <strong>Start Burp</strong> (proyecto temporal,
          «Use Burp defaults»).</li>
      </ol>
      <h4>2) Poner Burp «en medio» de tu navegador (proxy)</h4>
      <ol>
        <li>En Burp, pestaña superior <strong>Proxy</strong> → sub-pestaña
          <strong> Proxy settings</strong>. Comprueba que hay un listener en
          <code> 127.0.0.1:8080</code> (si no, <strong>Add</strong> → puerto 8080).</li>
        <li>La forma más fácil: pestaña <strong>Proxy</strong> → <strong>Intercept</strong> →
          botón <strong>Open Browser</strong>. Se abre un Chromium que ya pasa por Burp (sin
          configurar nada más). Navega por ahí tu objetivo.</li>
        <li>Si prefieres tu navegador: instala la extensión <strong>FoxyProxy</strong>, crea un
          perfil <code>127.0.0.1:8080</code> y actívalo solo mientras pruebas.</li>
      </ol>
      <h4>3) Ver HTTPS (instalar el certificado de Burp)</h4>
      <ol>
        <li>Con el proxy activo, visita <code>http://burp</code> → <strong>CA Certificate</strong>
          (descarga <code>cacert.der</code>).</li>
        <li>Firefox: Ajustes → Privacidad y seguridad → Certificados → <strong>Ver certificados</strong>
          → Autoridades → <strong>Importar</strong> → marca «Confiar para identificar sitios web».
          (Si usas el navegador de Burp del paso 2, ya confía y te saltas esto.)</li>
      </ol>
      <h4>4) Encontrar tu petición y mandarla a Repeater</h4>
      <ol>
        <li>Navega la web haciendo la acción que te interesa (abrir una factura, enviar un
          formulario…).</li>
        <li>En Burp: <strong>Proxy</strong> → <strong>HTTP history</strong>. Ahí está todo lo que
          pasó. Usa la barra <strong>Filter</strong> (arriba) para escribir el host y quitar ruido.</li>
        <li>Clic en la petición: abajo ves <strong>Request</strong> (lo que envías) y
          <strong> Response</strong> (lo que responde el servidor).</li>
        <li><strong>Clic derecho → «Send to Repeater»</strong> (o <code>Ctrl+R</code>). Sube a la
          pestaña <strong>Repeater</strong> (arriba).</li>
      </ol>
      <h4>5) Modificar y reenviar (Repeater)</h4>
      <ol>
        <li>En Repeater edita a mano la petición (cambia <strong>un</strong> parámetro: un
          <code> id</code>, un valor…).</li>
        <li>Pulsa <strong>Send</strong> (<code>Ctrl+Enter</code>). Mira en Response el
          <strong> Status</strong> (200, 403…), el <strong>Length</strong> y el cuerpo.</li>
        <li>Compara con la respuesta original: si con el cambio ves datos que no son tuyos → posible
          fallo.</li>
      </ol>
      <h4>6) Probar muchos valores (Intruder)</h4>
      <ol>
        <li>Sobre la petición: clic derecho → <strong>«Send to Intruder»</strong> (<code>Ctrl+I</code>).</li>
        <li>Pestaña <strong>Intruder</strong> → <strong>Positions</strong>: marca el valor a variar
          con <strong>Add §</strong>. En <strong>Payloads</strong> pon la lista (números, palabras…)
          y <strong>Start attack</strong>. Ordena por <strong>Status</strong>/<strong>Length</strong>
          para ver anomalías. (En Community va más lento.)</li>
      </ol>
      <h4>7) Cabeceras/User-Agent obligatorios de la plataforma (automático)</h4>
      <ol>
        <li>Para que TODAS tus peticiones lleven el User-Agent o la cabecera que exige el programa:
          <strong> Proxy → Proxy settings → Match and replace</strong> → <strong>Add</strong>.</li>
        <li>Tipo <strong>Request header</strong>, Match vacío para añadir, Replace
          <code> X-Secur0-Username: d1ngirhack</code> (o el User-Agent). Así se inyecta sola en todo
          el tráfico.</li>
      </ol>
      <h4>8) Dos cuentas (para IDOR/privilegios)</h4>
      <ol>
        <li>Abre <strong>dos navegadores/perfiles</strong> distintos (o uno normal y otro de
          incógnito) para no mezclar sesiones, ambos con el proxy de Burp.</li>
        <li>Regístrate con dos alias de email propios. Cuenta <strong>A</strong> = atacante, Cuenta
          <strong> B</strong> = víctima. Con la sesión de A intenta acceder a objetos de B cambiando
          el ID en Repeater.</li>
      </ol>
      <h4>Extras útiles</h4>
      <ul>
        <li><strong>Decoder</strong>: codificar/decodificar (URL, Base64).</li>
        <li><strong>Collaborator</strong> (SSRF/ciego, solo Pro): pega un subdominio y mira si el
          servidor te llama. En Community usa un listener propio (<code>interactsh</code>).</li>
        <li>Si <strong>no ves tráfico</strong>: revisa el proxy del navegador y el certificado (los
          avisos de HTTPS significan que falta el CA de Burp).</li>
      </ul>
    </HelpBox>
  )
}

export function SevBadge({ sev }) {
  return <span className={`badge sev-${sev || 'info'}`}>{sev || 'info'}</span>
}

export function Modal({ title, onClose, children, wide }) {
  useEffect(() => {
    const h = (e) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [onClose])
  return (
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal${wide ? ' wide' : ''}`}>
        <div className="row spread" style={{ marginBottom: 14 }}>
          <h2 style={{ margin: 0 }}>{title}</h2>
          <button className="btn sm ghost" onClick={onClose}>✕</button>
        </div>
        {children}
      </div>
    </div>
  )
}

export function Empty({ icon = '🗂️', children }) {
  return (
    <div className="empty">
      <div className="empty-icon">{icon}</div>
      {children}
    </div>
  )
}

export function Spinner() { return <span className="spinner" /> }

export function useToast() {
  const [toast, setToast] = useState(null)
  const show = (msg, err = false) => {
    setToast({ msg, err })
    setTimeout(() => setToast(null), 3500)
  }
  const node = toast ? <div className={`toast${toast.err ? ' err' : ''}`}>{toast.msg}</div> : null
  return [node, show]
}

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

/** Minimal markdown renderer: headings, bold, inline code, fences, lists. */
export function Markdown({ text }) {
  if (!text) return null
  const parts = escapeHtml(text).split(/```(?:\w+)?\n?/)
  const html = parts.map((part, i) => {
    if (i % 2 === 1) return `<pre class="code">${part.replace(/\n$/, '')}</pre>`
    return part
      .split('\n')
      .map((line) => {
        if (/^###\s/.test(line)) return `<h3>${line.slice(4)}</h3>`
        if (/^##\s/.test(line)) return `<h3>${line.slice(3)}</h3>`
        if (/^[-*]\s/.test(line)) return `<li>${line.slice(2)}</li>`
        if (line.trim() === '') return ''
        return `<p>${line}</p>`
      })
      .join('')
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>')
  }).join('')
  return <div className="md" dangerouslySetInnerHTML={{ __html: html }} />
}

// Robust clipboard copy. navigator.clipboard only exists in a "secure context"
// (HTTPS or localhost); when the app is opened over http://<IP>:port it is
// undefined, so we fall back to a hidden <textarea> + execCommand('copy').
export async function copyToClipboard(text) {
  const value = text == null ? '' : String(text)
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value)
      return true
    }
  } catch { /* fall through to the legacy path */ }
  try {
    const ta = document.createElement('textarea')
    ta.value = value
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.top = '-9999px'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.focus()
    ta.select()
    ta.setSelectionRange(0, value.length)
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

export function CopyBtn({ text }) {
  const [state, setState] = useState(null) // 'ok' | 'err' | null
  return (
    <button className="btn sm ghost" onClick={async () => {
      const ok = await copyToClipboard(text)
      setState(ok ? 'ok' : 'err')
      setTimeout(() => setState(null), 1800)
    }}>
      {state === 'ok' ? '✓ Copiado' : state === 'err' ? '✗ No se pudo' : '⧉ Copiar'}
    </button>
  )
}
