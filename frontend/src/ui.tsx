import { useEffect, useId, useRef, useState, type AnchorHTMLAttributes, type ReactNode } from 'react'
import { navigate, type Loaded, SEVERITIES } from './lib'
import type { AttackPath, Counts, EscalationStep, Severity } from './types'
import { tail, typeName } from './lib'

export function Link({ to, children, ...rest }: { to: string; children: ReactNode } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  return (
    <a {...rest} href={to} onClick={(e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return
      e.preventDefault()
      rest.onClick?.(e)
      navigate(to)
    }}>{children}</a>
  )
}

// Severity is drawn as shape, colour and word, so it never depends on colour alone.
const SHAPES: Record<Severity, ReactNode> = {
  critical: <path d="M6 0l6 6-6 6-6-6z" />,
  high: <path d="M6 1l6 10H0z" />,
  medium: <rect x="1.5" y="1.5" width="9" height="9" />,
  low: <circle cx="6" cy="6" r="4" fill="none" strokeWidth="2" stroke="currentColor" />,
}
export const SeverityMark = ({ level }: { level: Severity }) => <svg className={`mark ${level}`} viewBox="0 0 12 12" width="11" height="11" aria-hidden="true" fill="currentColor">{SHAPES[level]}</svg>
export const SeverityTag = ({ level }: { level: Severity }) => <span className="severity"><SeverityMark level={level} />{level}</span>

export const Status = ({ status }: { status: string }) => <span className={`status ${status.replace(' ', '-')}`}>{status}</span>

export function PageHead({ title, children, lead }: { title: string; children?: ReactNode; lead?: ReactNode }) {
  useEffect(() => { document.title = `${title} | CloudShield` }, [title])
  return (
    <header className="page-head">
      <div><h1 tabIndex={-1}>{title}</h1>{lead && <p className="lead">{lead}</p>}</div>
      {children && <div className="actions">{children}</div>}
    </header>
  )
}

export function Panel({ title, note, action, children, className = '' }: { title?: ReactNode; note?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel ${className}`}>
      {title && <div className="panel-head"><h2>{title}</h2>{action}</div>}
      {note && <p className="note">{note}</p>}
      {children}
    </section>
  )
}

export const ErrorNote = ({ children, retry }: { children: ReactNode; retry?: () => void }) => (
  <div className="error-note" role="alert"><span>{children}</span>{retry && <button className="quiet" onClick={retry}>Try again</button>}</div>
)
export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => <div className="empty"><strong>{title}</strong>{children && <p>{children}</p>}</div>
export const Loading = ({ rows = 6 }: { rows?: number }) => (
  <div className="loading" role="status"><span className="sr-only">Loading</span>{Array.from({ length: rows }, (_, i) => <i key={i} style={{ width: `${92 - ((i * 23) % 45)}%` }} />)}</div>
)

/** Loading, error and data states in one place. */
export function Load<T>({ from, children, rows }: { from: Loaded<T>; children: (data: T) => ReactNode; rows?: number }) {
  if (from.error) return <ErrorNote retry={from.reload}>{from.error}</ErrorNote>
  if (from.data === undefined) return <Loading rows={rows} />
  return <div className={from.loading ? 'stale' : undefined}>{children(from.data)}</div>
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: (props: { id: string; 'aria-describedby'?: string }) => ReactNode }) {
  const id = useId()
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, 'aria-describedby': hint ? `${id}-hint` : undefined })}
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </div>
  )
}

export function Select({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return <Field label={label}>{(p) => <select {...p} value={value} onChange={(e) => onChange(e.target.value)}>{options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}</select>}</Field>
}

export function Search({ label, value, onChange, placeholder }: { label: string; value: string; onChange: (v: string) => void; placeholder?: string }) {
  return <Field label={label}>{(p) => <input {...p} type="search" value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />}</Field>
}

export function Tabs<K extends string>({ tabs, value, onChange, label }: { tabs: [K, string][]; value: K; onChange: (k: K) => void; label: string }) {
  const move = (delta: number) => {
    const next = tabs[(tabs.findIndex(([k]) => k === value) + delta + tabs.length) % tabs.length]!
    onChange(next[0])
    document.getElementById(`tab-${next[0]}`)?.focus()
  }
  return (
    <div className="tabs" role="tablist" aria-label={label} onKeyDown={(e) => { if (e.key === 'ArrowRight') move(1); if (e.key === 'ArrowLeft') move(-1) }}>
      {tabs.map(([k, text]) => <button key={k} id={`tab-${k}`} role="tab" aria-selected={k === value} tabIndex={k === value ? 0 : -1} onClick={() => onChange(k)}>{text}</button>)}
    </div>
  )
}

export function Code({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const copy = () => navigator.clipboard.writeText(text).then(() => setState('copied'), () => setState('failed'))
  return (
    <figure className="code">
      <figcaption>{label}<button className="quiet" onClick={copy} aria-live="polite">{state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : 'Copy'}</button></figcaption>
      <pre tabIndex={0}>{text.trimEnd()}</pre>
    </figure>
  )
}

/** Side sheet for details. The native dialog element handles focus and Escape. */
export function Sheet({ title, onClose, children }: { title: ReactNode; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { const d = ref.current; if (d && !d.open) d.showModal(); return () => d?.close() }, [])
  return (
    <dialog ref={ref} className="sheet" onCancel={(e) => { e.preventDefault(); onClose() }} onClick={(e) => { if (e.target === ref.current) onClose() }}>
      <div className="sheet-body">
        <button className="close" onClick={onClose} aria-label="Close details"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="1.8" /></svg></button>
        <h2 className="sheet-title">{title}</h2>
        {children}
      </div>
    </dialog>
  )
}

/** An attack path drawn as a line with stations: entry on the left, the data on the right. */
export function Route({ path, compact = false }: { path: AttackPath; compact?: boolean }) {
  return (
    <ol className={compact ? 'route compact' : 'route'} aria-label={`Path to ${path.target_label}`}>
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
      <li className="origin neutral"><b title={start}>{tail(start)}</b><small>{start.includes(':role/') ? 'IAM role' : 'IAM user'}</small></li>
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

export function SeverityBar({ counts }: { counts: Counts }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0)
  if (!total) return <span className="muted">none</span>
  return (
    <span className="sevbar" role="img" aria-label={SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(', ')}>
      {SEVERITIES.filter((s) => counts[s]).map((s) => <i key={s} className={s} style={{ flexGrow: counts[s] }} title={`${counts[s]} ${s}`} />)}
    </span>
  )
}
