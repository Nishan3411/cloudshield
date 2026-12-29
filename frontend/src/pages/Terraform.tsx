import { useMemo, useRef, useState } from 'react'
import example from '../../../demo/terraform/insecure/main.tf?raw'
import { api } from '../api'
import { plural, SEVERITIES } from '../lib'
import type { IacFinding, IacReport, Me } from '../types'
import { Code, Empty, ErrorNote, Field, PageHead, Panel, SeverityMark, SeverityTag } from '../ui'

export function Terraform({ me }: { me: Me }) {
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
  const text = files[name] ?? ''
  return (
    <>
      <PageHead title="Terraform check" lead="The same policies, applied before anything is deployed. The command line tool behind this page also runs in CI.">
        <input ref={picker} type="file" multiple accept=".tf,.tfvars,.json" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={(e) => { void pick(e.target.files); e.target.value = '' }} />
        <button onClick={() => picker.current?.click()}>Open files</button>
        <button className="primary" onClick={check} disabled={busy || me.role === 'viewer'}>{busy ? 'Checking' : 'Check'}</button>
      </PageHead>
      {me.role === 'viewer' && <p className="callout">Your role can read results but not start a check.</p>}
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="iac">
        <Panel className="editor-panel" title={Object.keys(files).length > 1 ? undefined : name}>
          {Object.keys(files).length > 1 && <Field label="File">{(p) => <select {...p} value={name} onChange={(e) => setName(e.target.value)}>{Object.keys(files).map((f) => <option key={f}>{f}</option>)}</select>}</Field>}
          <Editor text={text} onChange={(v) => update({ ...files, [name]: v })} findings={report?.findings.filter((f) => f.location.file === name) ?? []} />
        </Panel>
        <div>{report ? <Results report={report} open={(f) => { setName(f.location.file); requestAnimationFrame(() => document.getElementById(`line-${f.location.line}`)?.scrollIntoView({ block: 'center', behavior: 'smooth' })) }} /> : <Empty title="Not checked yet">Edit the fictional example or open your own files, then press Check. Files are scanned in a temporary folder on this server and deleted afterwards.</Empty>}</div>
      </div>
    </>
  )
}

/** A plain textarea over a gutter. The gutter marks the lines that have findings. */
function Editor({ text, onChange, findings }: { text: string; onChange: (v: string) => void; findings: IacFinding[] }) {
  const lines = text.split('\n').length
  const marks = useMemo(() => {
    const m = new Map<number, IacFinding>()
    for (const f of findings) if (!f.suppressed && !m.has(f.location.line)) m.set(f.location.line, f)
    return m
  }, [findings])
  return (
    <div className="editor">
      <div className="gutter" aria-hidden="true">{Array.from({ length: lines }, (_, i) => { const f = marks.get(i + 1); return <span key={i} id={`line-${i + 1}`} className={f ? 'marked' : ''}>{f && <SeverityMark level={f.severity} />}{i + 1}</span> })}</div>
      <textarea aria-label="Terraform code" value={text} rows={lines} spellCheck={false} wrap="off" onChange={(e) => onChange(e.target.value)} />
    </div>
  )
}

function Results({ report, open }: { report: IacReport; open: (f: IacFinding) => void }) {
  const [shown, setShown] = useState<number | null>(null)
  const { summary: s } = report
  const failed = SEVERITIES.reduce((n, l) => n + s.failed[l], 0)
  return (
    <Panel title={failed ? plural(failed, 'problem') : 'No problem found'} note={`${plural(s.resources, 'resource')}, ${plural(s.checks, 'check')}, ${s.passed} passed${s.suppressed ? `, ${s.suppressed} suppressed in the code` : ''}${s.undetermined ? `, ${s.undetermined} depend on values known only after apply` : ''}.`}>
      {report.warnings.map((w) => <p key={w} className="callout">{w}</p>)}
      <ul className="iac-findings">{report.findings.map((f, i) => (
        <li key={i}>
          <button className="row-link" aria-expanded={shown === i} onClick={() => { setShown(shown === i ? null : i); open(f) }}>{f.title}</button>
          <p><SeverityTag level={f.severity} /> <code>{f.location.file}:{f.location.line}</code> {f.suppressed && <span className="muted">suppressed: {f.suppression_reason || 'no reason given'}</span>}</p>
          {f.note && <p className="muted">{f.note}</p>}
          {shown === i && <div><p><code>{f.resource}</code></p><p>{f.rationale}</p><p><b>Fix:</b> {f.remediation.summary}</p>{f.remediation.terraform && <Code label="Terraform" text={f.remediation.terraform} />}</div>}
        </li>
      ))}</ul>
    </Panel>
  )
}
