import React, { useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { Badge, Empty, Spinner, useToast } from '../components/ui'

const TABS = [
  ['arsenal', '🧰 Arsenal de herramientas'],
  ['bughunter', '🤖 Claude BugHunter (skills)'],
]

function Highlight({ text, q }) {
  if (!q) return text
  const i = text.toLowerCase().indexOf(q.toLowerCase())
  if (i < 0) return text
  return (
    <>
      {text.slice(0, i)}
      <mark>{text.slice(i, i + q.length)}</mark>
      {text.slice(i + q.length)}
    </>
  )
}

function Arsenal({ data, q }) {
  const [openCat, setOpenCat] = useState(null)
  const ql = q.trim().toLowerCase()

  const cats = useMemo(() => {
    if (!ql) return data.categories
    return data.categories
      .map((c) => ({
        ...c,
        groups: c.groups
          .map((g) => ({
            ...g,
            tools: g.tools.filter(
              (t) =>
                t.name.toLowerCase().includes(ql) ||
                (t.desc || '').toLowerCase().includes(ql) ||
                g.group.toLowerCase().includes(ql)
            ),
          }))
          .filter((g) => g.tools.length),
      }))
      .filter((c) => c.groups.length)
  }, [data.categories, ql])

  const total = cats.reduce((n, c) => n + c.groups.reduce((m, g) => m + g.tools.length, 0), 0)

  return (
    <div>
      <div className="alert info">
        <strong>{data.tool_count}</strong> herramientas de bug bounty curadas por{' '}
        <strong>{data.author}</strong>. Fuente:{' '}
        <a href={data.repo} target="_blank" rel="noreferrer">{data.repo}</a> ({data.license}).
        {ql && <> · <strong>{total}</strong> coincidencia(s).</>}
      </div>

      {cats.length === 0 ? (
        <div className="mt"><Empty icon="🔍">Ninguna herramienta coincide con «{q}».</Empty></div>
      ) : cats.map((c) => (
        <div key={c.category} className="mt">
          <h2 className="res-cat">{c.category}</h2>
          {c.groups.map((g) => {
            const key = `${c.category}/${g.group}`
            const open = ql ? true : openCat === key
            return (
              <div key={key} className="card res-group">
                <div className="row spread res-group-head" onClick={() => !ql && setOpenCat(open ? null : key)}>
                  <h3 style={{ margin: 0 }}>{g.group} <span className="muted small">({g.tools.length})</span></h3>
                  {!ql && <span className="muted">{open ? '▲' : '▼'}</span>}
                </div>
                {open && (
                  <div className="res-tools">
                    {g.tools.map((t) => (
                      <a key={t.url} className="res-tool" href={t.url} target="_blank" rel="noreferrer">
                        <div className="res-tool-name">🔗 <Highlight text={t.name} q={ql} /></div>
                        {t.desc && <div className="small muted"><Highlight text={t.desc} q={ql} /></div>}
                      </a>
                    ))}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      ))}
    </div>
  )
}

function BugHunter({ data, q }) {
  const ql = q.trim().toLowerCase()
  const match = (x) => !ql || x.name.toLowerCase().includes(ql) || (x.desc || '').toLowerCase().includes(ql)
  const skills = data.skills.filter(match)
  const commands = data.commands.filter(match)

  return (
    <div>
      <div className="alert info">
        <strong>{data.skill_count}</strong> skills + <strong>{data.command_count}</strong> comandos para{' '}
        <a href="https://docs.claude.com/en/docs/claude-code/skills" target="_blank" rel="noreferrer">Claude Code</a>,
        por <strong>{data.author}</strong>. Fuente:{' '}
        <a href={data.repo} target="_blank" rel="noreferrer">{data.repo}</a> ({data.license}).
        <div className="small mt">
          Instalación (dentro de Claude Code):
          <code className="res-inline-code">/plugin marketplace add elementalsouls/Claude-BugHunter</code>
          <code className="res-inline-code">/plugin install claude-bughunter@elementalsouls</code>
        </div>
      </div>

      {commands.length > 0 && (
        <>
          <h2 className="res-cat mt">Comandos ({commands.length})</h2>
          <div className="res-tools">
            {commands.map((c) => (
              <div key={c.name} className="res-tool">
                <div className="res-tool-name"><code>{c.name}</code></div>
                <div className="small muted"><Highlight text={c.desc} q={ql} /></div>
              </div>
            ))}
          </div>
        </>
      )}

      {skills.length > 0 && (
        <>
          <h2 className="res-cat mt">Skills de caza ({skills.length})</h2>
          <div className="res-tools">
            {skills.map((s) => (
              <div key={s.name} className="res-tool">
                <div className="res-tool-name">
                  <code>{s.name}</code>
                  {s.reports && <Badge kind="mut">{s.reports} reportes</Badge>}
                </div>
                <div className="small muted"><Highlight text={s.desc} q={ql} /></div>
              </div>
            ))}
          </div>
        </>
      )}

      {skills.length === 0 && commands.length === 0 && (
        <div className="mt"><Empty icon="🔍">Nada coincide con «{q}».</Empty></div>
      )}
    </div>
  )
}

export default function Resources() {
  const [data, setData] = useState(null)
  const [tab, setTab] = useState('arsenal')
  const [q, setQ] = useState('')
  const [toast, showToast] = useToast()

  useEffect(() => {
    api.get('/api/resources').then(setData).catch((e) => showToast(e.message, true))
  }, [])

  return (
    <div>
      {toast}
      <h1>📚 Recursos</h1>
      <div className="page-sub">
        Catálogo de herramientas y conocimiento de bug bounty, curado desde proyectos públicos de la
        comunidad. Úsalo para elegir la herramienta adecuada en cada fase y para profundizar por
        tipo de vulnerabilidad.
      </div>

      {!data ? <div className="mt"><Spinner /> Cargando catálogo…</div> : (
        <>
          <div className="row mt" style={{ gap: 8 }}>
            {TABS.map(([k, label]) => (
              <button key={k} className={`btn${tab === k ? ' primary' : ' ghost'}`} onClick={() => setTab(k)}>
                {label}
              </button>
            ))}
          </div>

          <input
            className="mt"
            style={{ maxWidth: 520 }}
            placeholder="🔎 Buscar por nombre, descripción o categoría (p. ej. idor, subdomain, ssrf, jwt)…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />

          <div className="mt">
            {tab === 'arsenal'
              ? <Arsenal data={data.arsenal} q={q} />
              : <BugHunter data={data.bughunter} q={q} />}
          </div>

          <p className="small muted mt">
            Los enlaces apuntan a repositorios de terceros; revisa su licencia y su código antes de
            usarlos, y empléalos solo contra objetivos autorizados y dentro del scope.
          </p>
        </>
      )}
    </div>
  )
}
