import { useMemo, useRef, useState, type ReactNode } from 'react'
import fixed from '../../../demo/terraform/fixed/main.tf?raw'
import example from '../../../demo/terraform/insecure/main.tf?raw'
import { api } from '../api'
import { useApp, useCan } from '../context'
import { check as checkSel, plural, save, SEVERITIES } from '../lib'
import type { IacFinding, IacReport } from '../types'
import { Block, Code, Empty, ErrorNote, Field, Head, Open, SeverityMark, SeverityTag, Switch } from '../ui'

/** Brings a line to the middle of the editor. The page itself moves only if the editor is out of sight. */
function show(line: number) {
  const el = document.getElementById(`line-${line}`), box = el?.closest('.editor')
  if (!el || !box) return
  box.scrollTo({ top: el.offsetTop - box.clientHeight / 2, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
  const r = box.getBoundingClientRect()
  if (r.top > innerHeight - 160 || r.bottom < 160) box.scrollIntoView({ block: 'center' })
}

export function Terraform() {
  const analyst = useCan('analyst'), { fail } = useApp()
  const [files, setFiles] = useState<Record<string, string>>({ 'main.tf': example })
  const [name, setName] = useState('main.tf')
  const [report, setReport] = useState<IacReport>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const picker = useRef<HTMLInputElement>(null)
  const update = (next: Record<string, string>) => { setFiles(next); setReport(undefined); setError(undefined) }
  const check = async () => {
    setBusy(true)
    setError(undefined)
    try { setReport(await api<IacReport>('/iac/scan', { body: { files } })) } catch (e) { setReport(undefined); setError((e as Error).message) }
    setBusy(false)
  }
  const pick = async (list: FileList | null) => {
    if (!list?.length) return
    const next = Object.fromEntries(await Promise.all([...list].map(async (f) => [f.name, await f.text()] as const)))
    update(next)
    setName(Object.keys(next)[0]!)
  }
  const sarif = () => api<unknown>('/iac/scan', { body: { files, format: 'sarif' } }).then((r) => save('cloudshield.sarif', JSON.stringify(r, null, 2), 'application/json'), fail)
  const text = files[name] ?? '', sample = text === example ? 'insecure' : text === fixed ? 'fixed' : ''
  return (
    <>
      <Head title="Terraform check" lead="The same policies, applied before anything is deployed. The command line tool behind this page also runs in CI.">
        <input ref={picker} type="file" multiple accept=".tf,.tfvars,.json" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={(e) => { void pick(e.target.files); e.target.value = '' }} />
        <Switch label="Example" value={sample} onChange={(v) => { update({ 'main.tf': v === 'fixed' ? fixed : example }); setName('main.tf') }} options={[['insecure', 'Insecure example'], ['fixed', 'Fixed example']]} />
        <button onClick={() => picker.current?.click()}>Open files</button>
        <button className="primary" onClick={check} disabled={busy || !analyst}>{busy ? 'Checking' : 'Check'}</button>
      </Head>
      {!analyst && <p className="callout">Your role can read results but not start a check.</p>}
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="iac">
        <section className="editor-panel" aria-label="Code">
          {Object.keys(files).length > 1 && <Field label="File" inline>{(p) => <select {...p} value={name} onChange={(e) => setName(e.target.value)}>{Object.keys(files).map((f) => <option key={f}>{f}</option>)}</select>}</Field>}
          <Editor text={text} onChange={(v) => update({ ...files, [name]: v })} findings={report?.findings.filter((f) => f.location.file === name) ?? []} />
        </section>
        <div>{report ? <Results report={report} sarif={sarif} open={(f) => { setName(f.location.file); requestAnimationFrame(() => show(f.location.line)) }} /> : <Empty title="Not checked yet">Edit the fictional example or open your own files, then press Check. Files are scanned in a temporary folder on this server and deleted afterwards.</Empty>}</div>
      </div>
    </>
  )
}

/** Colours for Terraform code. It only looks, so anything it does not know stays plain. */
const TOKENS = /(#[^\n]*|\/\/[^\n]*)|("(?:[^"\\\n]|\\.)*")|\b(resource|data|module|variable|output|locals|provider|terraform|true|false|null)\b|(\b\d+(?:\.\d+)?\b)|([A-Za-z_][\w-]*)(?=\s*=(?!=))/g
function coloured(text: string): ReactNode[] {
  const out: ReactNode[] = []
  let last = 0
  for (const m of text.matchAll(TOKENS)) { if (m.index > last) out.push(text.slice(last, m.index)); out.push(<i key={m.index} className={m[1] ? 'c' : m[2] ? 's' : m[3] ? 'k' : m[4] ? 'n' : 'a'}>{m[0]}</i>); last = m.index + m[0].length }
  out.push(text.slice(last))
  return out
}

/** A textarea with see-through text over the same text in colour. The gutter marks the lines that have findings. */
function Editor({ text, onChange, findings }: { text: string; onChange: (v: string) => void; findings: IacFinding[] }) {
  const lines = text.split('\n').length, colours = useMemo(() => coloured(text), [text]), under = useRef<HTMLPreElement>(null)
  const marks = useMemo(() => { const m = new Map<number, IacFinding>(); for (const f of findings) if (!f.suppressed && !m.has(f.location.line)) m.set(f.location.line, f); return m }, [findings])
  return (
    <div className="editor">
      <div className="gutter" aria-hidden="true">{Array.from({ length: lines }, (_, i) => { const f = marks.get(i + 1); return <span key={i} id={`line-${i + 1}`} className={f ? 'marked' : ''}>{f && <SeverityMark level={f.severity} />}{i + 1}</span> })}</div>
      <div className="code-area"><pre ref={under} aria-hidden="true">{[...marks.keys()].map((n) => <b key={n} style={{ top: `calc(${n - 1} * 1.6em + 0.7rem)` }} />)}{colours}</pre>
        <textarea aria-label="Terraform code" value={text} rows={lines} spellCheck={false} wrap="off" onChange={(e) => onChange(e.target.value)} onScroll={(e) => { if (under.current) under.current.style.transform = `translateX(${-e.currentTarget.scrollLeft}px)` }} /></div>
    </div>
  )
}

function Results({ report, open, sarif }: { report: IacReport; sarif: () => void; open: (f: IacFinding) => void }) {
  const [shown, setShown] = useState<number | null>(null)
  const { summary: s } = report
  const failed = SEVERITIES.reduce((n, l) => n + s.failed[l], 0)
  return (
    <Block action={<button onClick={sarif}>Download SARIF</button>} title={failed ? plural(failed, 'problem') : 'No problem found'} note={`${plural(s.resources, 'resource')}, ${plural(s.checks, 'check')}, ${s.passed} passed${s.suppressed ? `, ${s.suppressed} suppressed in the code` : ''}${s.undetermined ? `, ${s.undetermined} depend on values known only after apply` : ''}.`}>
      {report.warnings.map((w) => <p key={w} className="callout">{w}</p>)}
      <ul className="iac-findings">{report.findings.map((f, i) => (
        <li key={i}>
          <button className="row-link" aria-expanded={shown === i} onClick={() => { setShown(shown === i ? null : i); open(f) }}>{f.title}</button>
          <p><SeverityTag level={f.severity} /> <code>{f.location.file}:{f.location.line}</code> {f.suppressed && <span className="muted">suppressed: {f.suppression_reason || 'no reason given'}</span>}</p>
          {f.note && <p className="muted">{f.note}</p>}
          {shown === i && <div><p><code>{f.resource}</code> <Open sel={checkSel(f.policy)}>{f.policy}</Open></p><p>{f.rationale}</p><p><b>Fix:</b> {f.remediation.summary}</p>{f.remediation.terraform && <Code label="Terraform" text={f.remediation.terraform} />}</div>}
        </li>
      ))}</ul>
    </Block>
  )
}
