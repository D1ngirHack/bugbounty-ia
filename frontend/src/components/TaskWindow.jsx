import React, { useEffect, useRef, useState } from 'react'
import { api } from '../api'
import { CopyBtn, Markdown, Modal, Spinner } from './ui'
import PermissionTask from './PermissionTask'

const MAX_FILE = 5_000_000
const NOTHING_FOUND = 'Ejecutado a mano: no encontré nada relevante.'

export const isTask = (step) => step.status === 'needs_input' || step.status === 'manual'

/** One window for everything the app needs from the person, one task at a time. */
export default function TaskWindow({ scanId, tasks, permissions = [], onClose, onDone, showToast }) {
  const [current, setCurrent] = useState({ id: null, at: 0 })
  // Steps that need the same missing data are a single task: it is asked once.
  const asking = tasks.filter((t) => t.status === 'needs_input')
  // A browser waiting for permission comes first: a page is held until the person answers.
  const perms = permissions.map((p) => ({ ...p, id: `perm-${p.id}`, _permission: p }))
  const list = [...perms, ...asking.slice(0, 1), ...tasks.filter((t) => t.status === 'manual')]
  // Follow the task by id: new ones may arrive while the person is writing.
  const found = list.findIndex((t) => t.id === current.id)
  const at = found >= 0 ? found : Math.max(0, Math.min(current.at, list.length - 1))
  const task = list[at]
  const goTo = (i) => setCurrent({ id: list[i].id, at: i })
  useEffect(() => {
    if (task && (task.id !== current.id || at !== current.at)) setCurrent({ id: task.id, at })
  }, [task?.id, at])
  if (!task) return null

  return (
    <Modal wide title="✋ Te toca a ti" onClose={onClose}>
      <div className="row spread" style={{ marginBottom: 10 }}>
        <span className="small muted">{at + 1} de {list.length}</span>
        {list.length > 1 && (
          <div className="row">
            <button className="btn sm ghost" disabled={at === 0} onClick={() => goTo(at - 1)}>← Anterior</button>
            <button className="btn sm ghost" disabled={at === list.length - 1} onClick={() => goTo(at + 1)}>Siguiente →</button>
          </div>
        )}
      </div>
      {task._permission
        ? <PermissionTask key={task.id} permission={task._permission} onDone={onDone} showToast={showToast} />
        : task.status === 'needs_input'
          ? <MissingData key="data" scanId={scanId} task={task} count={asking.length} onDone={onDone} showToast={showToast} />
          : <RunYourself key={task.id} task={task} onDone={onDone} showToast={showToast} />}
      <p className="small muted mt">
        Puedes cerrar esta ventana y seguir más tarde: tus tareas quedan guardadas en el escaneo.
      </p>
    </Modal>
  )
}

function MissingData({ scanId, task, count, onDone, showToast }) {
  const [values, setValues] = useState(() => Object.fromEntries(task.needs.map((n) => [n.key, n.current || ''])))
  const [saving, setSaving] = useState(false)
  const ready = task.needs.every((n) => values[n.key]?.trim())

  const save = async (e) => {
    e.preventDefault()
    setSaving(true)
    try {
      await api.post(`/api/scans/${scanId}/identity`, values)
      showToast('Guardado en Ajustes ✓ — la app continúa sola')
      await onDone()
    } catch (err) { showToast(err.message, true) }
    setSaving(false)
  }

  return (
    <form onSubmit={save}>
      <h3>Falta un dato para poder continuar</h3>
      <div className="alert warn task-why">
        {task.reason} {count > 1 ? `Hay ${count} pasos esperando.` : 'Hay un paso esperando.'} No
        se ha enviado nada al objetivo.
      </div>
      <p>Búscalo en la página del programa, en los requisitos de participación. Solo tienes que
        escribirlo una vez: se guarda en <strong>Ajustes</strong> para esta plataforma.</p>
      {task.needs.map((n, i) => (
        <div key={n.key}>
          <label htmlFor={`need-${n.key}`}>{n.label}</label>
          {n.key === 'headers' ? (
            <textarea id={`need-${n.key}`} rows={3} className="mono" autoFocus={i === 0} value={values[n.key]}
              placeholder={`Ej.: ${n.example}`} onChange={(e) => setValues({ ...values, [n.key]: e.target.value })} />
          ) : (
            <input id={`need-${n.key}`} className="mono" autoFocus={i === 0} value={values[n.key]}
              placeholder={`Ej.: ${n.example}`} onChange={(e) => setValues({ ...values, [n.key]: e.target.value })} />
          )}
        </div>
      ))}
      <button className="btn primary mt" disabled={!ready || saving}>
        {saving ? <Spinner /> : '💾 Guardar y continuar'}
      </button>
    </form>
  )
}

function RunYourself({ task, onDone, showToast }) {
  const [text, setText] = useState('')
  const [saving, setSaving] = useState(false)
  const fileRef = useRef(null)

  const run = async (action, message) => {
    setSaving(true)
    try {
      await action()
      showToast(message)
      await onDone()
    } catch (err) { showToast(err.message, true) }
    setSaving(false)
  }
  const send = (output) => run(() => api.post(`/api/steps/${task.id}/output`, { output }), 'Resultado enviado ✓')
  const skip = () => run(() => api.post(`/api/steps/${task.id}/skip`), 'Paso omitido')

  const loadFile = async (e) => {
    const file = e.target.files[0]
    e.target.value = ''
    if (!file) return
    if (file.size > MAX_FILE) return showToast('El fichero pasa de 5 MB: deja solo la parte interesante', true)
    setText(await file.text())
  }

  return (
    <div>
      <h3>{task.title}</h3>
      {task.reason && (
        <div className="alert warn task-why"><strong>Por qué no lo hace la app:</strong> {task.reason}</div>
      )}
      {task.purpose && <p className="small muted">💡 {task.purpose}</p>}
      <ol className="task-steps">
        <li>Comprueba que las reglas del programa permiten esta prueba. Si no, pulsa «Omitir».</li>
        <li>Copia el comando y ejecútalo en tu terminal.</li>
        <li>Pega abajo todo lo que salga, o sube la salida en un <code>.txt</code>.</li>
      </ol>
      <div className="row spread">
        <span className="small muted">Comando</span>
        <CopyBtn text={task.command} />
      </div>
      <pre className="code">{task.command}</pre>
      {task.guide && (
        <details className="helpbox">
          <summary>📖 Instrucciones completas: instalación, cabeceras y qué buscar</summary>
          <div className="helpbox-body"><Markdown text={task.guide} /></div>
        </details>
      )}
      <label htmlFor="task-output">Resultado</label>
      <textarea id="task-output" rows={6} className="mono" value={text} onChange={(e) => setText(e.target.value)}
        placeholder="Pega aquí la salida de tu terminal…" />
      <div className="row wrap mt">
        <button className="btn primary" disabled={!text.trim() || saving} onClick={() => send(text)}>
          {saving ? <Spinner /> : '📤 Enviar resultado'}
        </button>
        <button className="btn" disabled={saving} onClick={() => fileRef.current.click()}>📎 Subir .txt</button>
        <input ref={fileRef} type="file" accept=".txt,.log,.json,.jsonl,text/plain" hidden onChange={loadFile} />
        <button className="btn" disabled={saving} onClick={() => send(NOTHING_FOUND)}>No encontré nada</button>
        <button className="btn ghost" disabled={saving} onClick={skip}>Omitir</button>
      </div>
    </div>
  )
}
