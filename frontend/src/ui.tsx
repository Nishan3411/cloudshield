import { useEffect, useId, useLayoutEffect, useRef, useState, type AnchorHTMLAttributes, type KeyboardEvent, type MouseEvent as RMouseEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { carry, navigate, openSel, parseSel, plural, save, SEVERITIES, selText, setParams, tail, toCsv, typeName, useRoute, useStored, type Loaded, type Sel } from './lib'
import { SeverityMark, SeverityTag } from './marks'
import type { AttackPath, Counts, EscalationStep } from './types'

export { SeverityMark, SeverityTag }

const plainClick = (e: RMouseEvent) => !(e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0)

export function Link({ to, children, ...rest }: { to: string; children: ReactNode } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  useRoute()
  return <a {...rest} href={carry(to)} onClick={(e) => { if (!plainClick(e)) return; e.preventDefault(); rest.onClick?.(e); navigate(carry(to)) }}>{children}</a>
}

/** Opens something in the inspector without leaving the page. As a link it can also be opened in a new tab. */
export function Open({ sel, children, className = 'row-link', ...rest }: { sel: Sel; children: ReactNode; className?: string } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  const { path, params } = useRoute(), query = new URLSearchParams(params), here = params.get('sel') === selText(sel)
  query.set('sel', selText(sel))
  return <a {...rest} className={className} href={`${path}?${query}`} aria-current={here ? 'true' : undefined} onClick={(e) => { if (!plainClick(e)) return; e.preventDefault(); openSel(sel) }}>{children}</a>
}

export const Status = ({ status }: { status: string }) => <span className={`status ${status.replace(' ', '-')}`}>{status}</span>

const X = <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="1.7" /></svg>
export const Close = ({ onClick, label = 'Close' }: { onClick: () => void; label?: string }) => <button className="icon-button" onClick={onClick} aria-label={label} title={label}>{X}</button>

export function Head({ title, children, lead }: { title: string; children?: ReactNode; lead?: ReactNode }) {
  useEffect(() => { document.title = `${title} | CloudShield` }, [title])
  return <header className="head"><div><h1 tabIndex={-1}>{title}</h1>{lead && <p className="lead">{lead}</p>}</div>{children && <div className="actions">{children}</div>}</header>
}

/** A part of a page: a rule, a heading and the content. No box. */
export function Block({ title, note, action, children, className = '' }: { title?: ReactNode; note?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={`block ${className}`}>{(title || action) && <div className="block-head">{title && <h2>{title}</h2>}{action}</div>}{note && <p className="note">{note}</p>}{children}</section>
}

export const ErrorNote = ({ children, retry }: { children: ReactNode; retry?: () => void }) => <div className="error-note" role="alert"><span>{children}</span>{retry && <button className="quiet" onClick={retry}>Try again</button>}</div>
export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => (
  <div className="empty"><svg className="iso" viewBox="-60 -34 120 74" width="120" height="74" aria-hidden="true"><path className="floor" d="M0 -30L52 0L0 30L-52 0Z" /><path className="wl" d="M-52 0L0 30V38L-52 8Z" /><path className="wr" d="M52 0L0 30V38L52 8Z" /></svg><div><strong>{title}</strong>{children && <p>{children}</p>}</div></div>
)
export const Loading = ({ rows = 6 }: { rows?: number }) => <div className="loading" role="status"><span className="sr-only">Loading</span>{Array.from({ length: rows }, (_, i) => <i key={i} style={{ width: `${92 - ((i * 23) % 45)}%` }} />)}</div>

/** Loading, error and data in one place. */
export function Load<T>({ from, children, rows, className }: { from: Loaded<T>; children: (data: T) => ReactNode; rows?: number; className?: string }) {
  if (from.error) return <ErrorNote retry={from.reload}>{from.error}</ErrorNote>
  if (from.data === undefined) return <Loading rows={rows} />
  return <div className={[className, from.loading ? 'stale' : ''].filter(Boolean).join(' ') || undefined}>{children(from.data)}</div>
}

export function Field({ label, hint, children, inline }: { label: string; hint?: ReactNode; children: (props: { id: string; 'aria-describedby'?: string }) => ReactNode; inline?: boolean }) {
  const id = useId()
  return <div className={inline ? 'field inline' : 'field'}><label htmlFor={id}>{label}</label>{children({ id, 'aria-describedby': hint ? `${id}-hint` : undefined })}{hint && <small id={`${id}-hint`}>{hint}</small>}</div>
}
export const Select = ({ label, value, onChange, options, inline }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][]; inline?: boolean }) =>
  <Field label={label} inline={inline}>{(p) => <select {...p} value={value} onChange={(e) => onChange(e.target.value)}>{options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}</select>}</Field>
export const Search = ({ label, value, onChange, placeholder }: { label: string; value: string; onChange: (v: string) => void; placeholder?: string }) =>
  <Field label={label}>{(p) => <input {...p} type="search" value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />}</Field>

export function Tabs<K extends string>({ tabs, value, onChange, label }: { tabs: [K, ReactNode][]; value: K; onChange: (k: K) => void; label: string }) {
  const id = useId()
  const move = (d: number) => { const next = tabs[(tabs.findIndex(([k]) => k === value) + d + tabs.length) % tabs.length]!; onChange(next[0]); document.getElementById(id + next[0])?.focus() }
  return (
    <div className="tabs" role="tablist" aria-label={label} onKeyDown={(e) => { if (e.key === 'ArrowRight') move(1); if (e.key === 'ArrowLeft') move(-1) }}>
      {tabs.map(([k, text]) => <button key={k} id={id + k} role="tab" aria-selected={k === value} tabIndex={k === value ? 0 : -1} onClick={() => onChange(k)}>{text}</button>)}
    </div>
  )
}

/** One of a few choices, side by side. */
export function Switch<K extends string>({ options, value, onChange, label }: { options: [K, ReactNode][]; value: K; onChange: (k: K) => void; label: string }) {
  return <div className="switch" role="group" aria-label={label}>{options.map(([k, text]) => <button key={k} aria-pressed={k === value} onClick={() => onChange(k)}>{text}</button>)}</div>
}

export function Code({ text, label, file }: { text: string; label: string; file?: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const copy = () => navigator.clipboard.writeText(text).then(() => setState('copied'), () => setState('failed'))
  return (
    <figure className="code">
      <figcaption>{label}<span>{file && <button className="quiet" onClick={() => save(file, text)}>Download</button>}<button className="quiet" onClick={copy} aria-live="polite">{state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : 'Copy'}</button></span></figcaption>
      <pre tabIndex={0}>{text.trimEnd()}</pre>
    </figure>
  )
}

/** The native dialog element handles focus and Escape. */
export function Dialog({ title, onClose, children, className = 'dialog' }: { title: string; onClose: () => void; children: ReactNode; className?: string }) {
  const ref = useRef<HTMLDialogElement>(null), id = useId()
  useEffect(() => { const d = ref.current; if (d && !d.open) d.showModal(); return () => d?.close() }, [])
  return (
    <dialog ref={ref} className={className} aria-labelledby={id} onCancel={(e) => { e.preventDefault(); onClose() }} onClick={(e) => { if (e.target === ref.current) onClose() }}>
      <div className="dialog-body"><div className="dialog-head"><h2 id={id}>{title}</h2><Close onClick={onClose} /></div>{children}</div>
    </dialog>
  )
}

export function Confirm({ title, children, yes, danger, onYes, onClose }: { title: string; children: ReactNode; yes: string; danger?: boolean; onYes: () => void; onClose: () => void }) {
  return <Dialog title={title} onClose={onClose}>{children}<div className="act"><button className={danger ? 'danger' : 'primary'} onClick={() => { onClose(); onYes() }}>{yes}</button><button onClick={onClose}>Cancel</button></div></Dialog>
}

// --- menus -------------------------------------------------------------------------------------------------

export interface Item { text: string; run: () => void; danger?: boolean; disabled?: boolean }
export function Menu({ items, at, onClose, label }: { items: Item[]; at: { x: number; y: number }; onClose: () => void; label: string }) {
  const ref = useRef<HTMLDivElement>(null), [pos, setPos] = useState(at), back = useRef(document.activeElement as HTMLElement | null)
  useLayoutEffect(() => { const r = ref.current!.getBoundingClientRect(); setPos({ x: Math.max(8, Math.min(at.x, innerWidth - r.width - 8)), y: Math.min(at.y, innerHeight - r.height - 8) }); ref.current!.querySelector('button')?.focus() }, [at.x, at.y])
  useEffect(() => {
    const away = (e: Event) => { if (!ref.current?.contains(e.target as Node)) onClose() }
    addEventListener('pointerdown', away, true); addEventListener('scroll', away, true); addEventListener('resize', onClose)
    return () => { removeEventListener('pointerdown', away, true); removeEventListener('scroll', away, true); removeEventListener('resize', onClose) }
  }, [onClose])
  const keys = (e: KeyboardEvent) => {
    const all = [...ref.current!.querySelectorAll<HTMLButtonElement>('button:not(:disabled)')], i = all.indexOf(document.activeElement as HTMLButtonElement), d = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (d) { e.preventDefault(); all[(i + d + all.length) % all.length]?.focus() }
    if (e.key === 'Escape' || e.key === 'Tab') { e.preventDefault(); e.stopPropagation(); onClose(); back.current?.focus() }
  }
  return createPortal(<div ref={ref} className="menu-pop" role="menu" aria-label={label} style={{ left: pos.x, top: pos.y }} onKeyDown={keys}>{items.map((i) => <button key={i.text} role="menuitem" disabled={i.disabled} className={i.danger ? 'bad' : undefined} onClick={() => { onClose(); i.run() }}>{i.text}</button>)}</div>, document.body)
}

// --- tables ------------------------------------------------------------------------------------------------

export interface Col<T> { key: string; name: string; num?: boolean; hide?: 'sm' | 'md'; sort?: (r: T) => string | number; text?: (r: T) => string | number; cell: (r: T) => ReactNode }
const SIZES = [25, 50, 100]
export type Density = 'comfortable' | 'compact'

/** A table with sorting, pages, row menus, selection and export. Sort order and page are kept in the address. */
export function DataTable<T>({ rows, cols, id, caption, file, sel, menu, pick, className = '', first }: {
  rows: T[]; cols: Col<T>[]; id: (r: T) => string; caption: ReactNode; file?: string; sel?: (r: T) => Sel; menu?: (r: T) => Item[]; className?: string; first?: string
  pick?: { set: Set<string>; onChange: (s: Set<string>) => void; can?: (r: T) => boolean; label: (r: T) => string }
}) {
  const { params } = useRoute(), [open, setOpen] = useState<{ row: T; x: number; y: number } | null>(null), [size, setSize] = useStored('page-size', 25), body = useRef<HTMLTableSectionElement>(null)
  const [key = '', dir = 'asc'] = (params.get('sort') ?? first ?? '').split('.'), col = cols.find((c) => c.key === key && c.sort)
  const sorted = col ? [...rows].sort((a, b) => { const x = col.sort!(a), y = col.sort!(b); return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))) * (dir === 'desc' ? -1 : 1) }) : rows
  const pages = Math.max(1, Math.ceil(rows.length / size)), page = Math.min(Math.max(0, Number(params.get('page')) || 0), pages - 1), shown = sorted.slice(page * size, (page + 1) * size)
  const here = params.get('sel'), able = pick ? shown.filter((r) => pick.can?.(r) ?? true) : [], all = able.length > 0 && able.every((r) => pick!.set.has(id(r)))
  const toggle = (ids: string[], on: boolean) => { const next = new Set(pick!.set); ids.forEach((i) => (on ? next.add(i) : next.delete(i))); pick!.onChange(next) }
  const keys = (e: KeyboardEvent) => {
    if ((e.target as HTMLElement).closest('input, select, textarea')) return
    const d = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[e.key]
    if (!d) return
    const links = [...body.current!.querySelectorAll<HTMLElement>('tr > * .row-link:first-of-type')], i = links.indexOf(document.activeElement as HTMLElement)
    if (i < 0) return
    e.preventDefault(); links[Math.max(0, Math.min(links.length - 1, i + d))]?.focus()
  }
  return (
    <div className={`table-box ${className}`}>
      <div className="table-top"><p>{caption}</p>{file && <button className="quiet" onClick={() => save(`${file}.csv`, toCsv(cols.map((c) => c.name), sorted.map((r) => cols.map((c) => (c.text ?? c.sort)?.(r) ?? ''))), 'text/csv')}>Export CSV</button>}</div>
      <div className="scroll"><table>
        <thead><tr>
          {pick && <th className="pick"><input type="checkbox" aria-label="Select every row on this page" checked={all} disabled={!able.length} onChange={() => toggle(able.map(id), !all)} /></th>}
          {cols.map((c) => <th key={c.key} className={[c.num && 'num', c.hide && `hide-${c.hide}`].filter(Boolean).join(' ') || undefined} aria-sort={col === c ? (dir === 'desc' ? 'descending' : 'ascending') : undefined}>
            {c.sort ? <button onClick={() => setParams({ sort: `${c.key}.${col === c && dir === 'asc' ? 'desc' : 'asc'}`, page: undefined })}>{c.name}<svg viewBox="0 0 8 10" width="8" height="10" aria-hidden="true"><path d="M4 0l3 4H1z" className={col === c && dir !== 'desc' ? 'on' : ''} /><path d="M4 10L1 6h6z" className={col === c && dir === 'desc' ? 'on' : ''} /></svg></button> : c.name}
          </th>)}
          {menu && <th className="more"><span className="sr-only">Actions</span></th>}
        </tr></thead>
        <tbody ref={body} onKeyDown={keys}>{shown.map((r) => {
          const mine = sel ? selText(sel(r)) : null
          return (
            <tr key={id(r)} aria-selected={mine && mine === here ? true : undefined} onContextMenu={menu ? (e) => { if ((e.target as HTMLElement).closest('input')) return; e.preventDefault(); setOpen({ row: r, x: e.clientX, y: e.clientY }) } : undefined}>
              {pick && <td className="pick"><input type="checkbox" aria-label={`Select ${pick.label(r)}`} disabled={pick.can && !pick.can(r)} checked={pick.set.has(id(r))} onChange={(e) => toggle([id(r)], e.target.checked)} /></td>}
              {cols.map((c) => <td key={c.key} className={[c.num && 'num', c.hide && `hide-${c.hide}`].filter(Boolean).join(' ') || undefined}>{c.cell(r)}</td>)}
              {menu && <td className="more"><button className="icon-button" aria-haspopup="menu" aria-label="Row actions" onClick={(e) => { const b = e.currentTarget.getBoundingClientRect(); setOpen({ row: r, x: b.right - 200, y: b.bottom + 4 }) }}><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" fill="currentColor"><circle cx="3" cy="8" r="1.4" /><circle cx="8" cy="8" r="1.4" /><circle cx="13" cy="8" r="1.4" /></svg></button></td>}
            </tr>
          )
        })}</tbody>
      </table></div>
      {rows.length > SIZES[0]! && (
        <div className="pager">
          <Select label="Rows" inline value={String(size)} onChange={(v) => { setSize(Number(v)); setParams({ page: undefined }) }} options={SIZES.map((n) => [String(n), String(n)])} />
          <span>{page * size + 1} to {Math.min(rows.length, (page + 1) * size)} of {rows.length}</span>
          <button disabled={page === 0} onClick={() => setParams({ page: page > 1 ? String(page - 1) : undefined })}>Previous</button><button disabled={page + 1 >= pages} onClick={() => setParams({ page: String(page + 1) })}>Next</button>
        </div>
      )}
      {open && menu && <Menu items={menu(open.row)} at={open} onClose={() => setOpen(null)} label="Row actions" />}
    </div>
  )
}

/** Filters under a name, for this browser. */
export function SavedViews({ page, standard }: { page: string; standard: [string, string][] }) {
  const { path, params } = useRoute(), [own, setOwn] = useStored<[string, string][]>(`views-${page}`, []), [naming, setNaming] = useState(false)
  const now = new URLSearchParams(params); for (const k of ['sel', 'page', 'cloud']) now.delete(k)
  const same = (q: string) => { const a = new URLSearchParams(q); a.sort(); const b = new URLSearchParams(now); b.sort(); return a.toString() === b.toString() }
  const views = [...standard, ...own], known = views.some(([, q]) => same(q))
  return (
    <div className="views" role="group" aria-label="Saved views">
      {views.map(([name, q]) => <span key={name} className={same(q) ? 'view on' : 'view'}><button aria-pressed={same(q)} onClick={() => navigate(carry(path + (q ? `?${q}` : '')))}>{name}</button>{own.some(([n]) => n === name) && <button className="drop" aria-label={`Forget the view ${name}`} onClick={() => setOwn(own.filter(([n]) => n !== name))}>{X}</button>}</span>)}
      {!known && !naming && <button className="quiet" onClick={() => setNaming(true)}>Save this view</button>}
      {naming && <form onSubmit={(e) => { e.preventDefault(); const name = String(new FormData(e.currentTarget).get('name')).trim(); if (name) setOwn([...own.filter(([n]) => n !== name), [name, now.toString()]]); setNaming(false) }}><input name="name" aria-label="Name of the view" placeholder="Name" maxLength={40} autoFocus required /><button className="primary">Save</button><button type="button" onClick={() => setNaming(false)}>Cancel</button></form>}
    </div>
  )
}

// --- paths ------------------------------------------------------------------------------------------------

/** A path as a line with stations, going down to the data. */
export function Route({ path, compact = false, cut = false }: { path: AttackPath; compact?: boolean; cut?: boolean }) {
  return (
    <ol className={`route${compact ? ' compact' : ''}${cut ? ' cut' : ''}`} aria-label={`${cut ? 'Closed path' : 'Path'} to ${path.target_label}`}>
      <li className="origin"><b>Internet</b></li>
      {path.steps.map((s, i) => (
        <li key={i} className={i === path.steps.length - 1 ? 'target' : ''}>
          <span className="via">{s.kind}{!compact && ` ${Math.round(s.likelihood * 100)}%`}</span>
          <b title={s.dst}>{s.dst_label}</b>
          {!compact && <small>{typeName(s.dst_kind)}{s.attrs.ports ? `, ${String(s.attrs.ports)}` : ''}</small>}
        </li>
      ))}
    </ol>
  )
}

export function Escalation({ start, steps, target }: { start: string; steps: EscalationStep[]; target: string }) {
  return (
    <ol className="route" aria-label={`Escalation from ${tail(start)}`}>
      <li className="origin"><b title={start}>{tail(start)}</b><small>{start.includes(':role/') ? 'IAM role' : 'IAM user'}</small></li>
      {steps.map((s, i) => (
        <li key={i} className={i === steps.length - 1 ? 'target' : ''}>
          <span className="via">{s.title}{s.conditional && ' (conditional)'}</span>
          <b title={s.dst}>{s.dst === 'ADMIN' ? 'Administrator' : tail(s.dst)}</b>
          <small>{s.dst === 'ADMIN' || s.dst === target ? 'full control of the account' : 'IAM identity'}</small>
        </li>
      ))}
    </ol>
  )
}

export const PathScore = ({ path, was }: { path: AttackPath; was?: boolean }) => <span className={`path-score ${was ? 'was' : path.level}`}><b>{path.score}</b>{was ? 'closed' : path.level}</span>

export function SeverityBar({ counts, max }: { counts: Counts; max?: number }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0)
  if (!total) return <span className="muted">none</span>
  return <span className="sevbar" role="img" aria-label={SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(', ')} style={max ? { width: `${(total / max) * 100}%` } : undefined}>{SEVERITIES.filter((s) => counts[s]).map((s) => <i key={s} className={s} style={{ flexGrow: counts[s] }} title={`${counts[s]} ${s}`} />)}</span>
}
export const total = (counts: Counts) => SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0)

export const Gain = ({ by, paths }: { by: number; paths: number }) => <span className="gain"><b>+{by.toFixed(1)}</b>{paths > 0 && <small>closes {plural(paths, 'path')}</small>}</span>
export { parseSel }
