import React, { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { Spinner } from './ui'

const EMPTY = { name: '', email: '', username: '', password: '', role: '', notes: '' }

/** Test accounts for the autonomous browser. The AI never sees the passwords. */
export default function AccountsCard({ project, showToast }) {
  const [accounts, setAccounts] = useState([])
  const [draft, setDraft] = useState(EMPTY)
  const [editing, setEditing] = useState(null)
  const [busy, setBusy] = useState(false)
  const [open, setOpen] = useState(false)

  const autoCreate = async () => {
    try {
      const res = await api.post(`/api/projects/${project.id}/accounts/auto`)
      showToast(res.message || 'Cuentas creadas ✓')
      load()
    } catch (e) { showToast(e.message, true) }
  }

  const load = useCallback(async () => {
    setAccounts(await api.get(`/api/projects/${project.id}/accounts`))
  }, [project.id])
  useEffect(() => { load() }, [load])

  const save = async () => {
    setBusy(true)
    try {
      if (editing) {
        await api.put(`/api/accounts/${editing}`, { ...draft })
        showToast('Cuenta guardada ✓')
      } else {
        const created = await api.post(`/api/projects/${project.id}/accounts`, draft)
        showToast(created.generated ? 'Cuenta creada con contraseña aleatoria ✓' : 'Cuenta creada ✓')
      }
      setDraft(EMPTY); setEditing(null); await load()
    } catch (e) { showToast(e.message, true) }
    setBusy(false)
  }

  const edit = (a) => { setEditing(a.id); setDraft({ ...EMPTY, ...a, password: '' }); setOpen(true) }
  const remove = async (id) => {
    if (!confirm('¿Eliminar esta cuenta de prueba?')) return
    await api.del(`/api/accounts/${id}`); await load()
    if (editing === id) { setEditing(null); setDraft(EMPTY) }
  }

  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div className="row spread" style={{ cursor: 'pointer' }} onClick={() => setOpen(!open)}>
        <h2 style={{ margin: 0 }}>👥 Cuentas de prueba {accounts.length > 0 && <span className="small muted">({accounts.length})</span>}
          <button className="btn sm" onClick={autoCreate}>🤖 Auto-crear A y B</button>
        </h2>
        <span className="muted">{open ? '▾' : '▸'}</span>
      </div>
      {open && (
        <div className="mt">
          <p className="small muted">
            Las usa el <strong>navegador autónomo</strong> para iniciar sesión y comparar qué ve cada
            una. La IA <strong>nunca ve las contraseñas</strong>: escribe <code>{'{{cuenta.A.contraseña}}'}</code> y
            la app pone el valor. <strong>No uses contraseñas personales.</strong>
          </p>
          {accounts.map((a) => (
            <div key={a.id} className="row spread" style={{ padding: '6px 0', borderBottom: '1px solid var(--line)' }}>
              <div><strong>{a.name}</strong> <span className="small muted">{a.email || a.username || '—'} {a.role && `· ${a.role}`}</span></div>
              <div className="row">
                <button className="btn sm ghost" onClick={() => edit(a)}>Editar</button>
                <button className="btn sm ghost danger" onClick={() => remove(a.id)}>✕</button>
              </div>
            </div>
          ))}
          <div className="row wrap mt" style={{ gap: 8 }}>
            <input className="grow" style={{ maxWidth: 70 }} placeholder="A" value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            <input className="grow" placeholder="correo (opcional)" value={draft.email}
              onChange={(e) => setDraft({ ...draft, email: e.target.value })} />
            <input className="grow" placeholder="usuario" value={draft.username}
              onChange={(e) => setDraft({ ...draft, username: e.target.value })} />
            <input className="grow" type="password" placeholder={editing ? 'nueva contraseña' : 'contraseña (vacío = aleatoria)'}
              value={draft.password} onChange={(e) => setDraft({ ...draft, password: e.target.value })} />
            <input className="grow" style={{ maxWidth: 110 }} placeholder="rol" value={draft.role}
              onChange={(e) => setDraft({ ...draft, role: e.target.value })} />
            <button className="btn primary sm" onClick={save} disabled={busy || !draft.name.trim()}>
              {busy ? <Spinner /> : editing ? 'Guardar' : 'Añadir'}
            </button>
            {editing && <button className="btn sm ghost" onClick={() => { setEditing(null); setDraft(EMPTY) }}>Cancelar</button>}
          </div>
        </div>
      )}
    </div>
  )
}
