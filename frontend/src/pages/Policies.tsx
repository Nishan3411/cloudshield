import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { useApp, useCan } from '../context'
import { check, controls, openSel, plural, PROVIDERS, refreshAll, setParams, shortDate, typeName, useApi, useCloud, useRoute } from '../lib'
import type { ExceptionRow, PolicyResult, Technique } from '../types'
import { DataTable, Dialog, Empty, ErrorNote, Field, Head, Load, Open, Search, Select, SeverityTag, Status, Tabs, type Col } from '../ui'

type Tab = 'checks' | 'exceptions' | 'techniques'
const COLS: Col<PolicyResult>[] = [
  { key: 'title', name: 'Problem it looks for', sort: (p) => p.title, cell: (p) => <><Open sel={check(p.id)}>{p.title}</Open><small>{p.id}</small></> },
  { key: 'severity', name: 'Severity', sort: (p) => ({ critical: 0, high: 1, medium: 2, low: 3 })[p.severity], text: (p) => p.severity, cell: (p) => <SeverityTag level={p.severity} /> },
  { key: 'resource', name: 'Looks at', hide: 'sm', sort: (p) => typeName(p.resource), cell: (p) => <>{typeName(p.resource)}<small>{PROVIDERS[p.provider]}</small></> },
  { key: 'area', name: 'Area', hide: 'md', sort: (p) => p.category, cell: (p) => p.category },
  { key: 'cis', name: 'CIS control', hide: 'md', sort: (p) => controls(p.frameworks), cell: (p) => controls(p.frameworks) || <span className="muted">not mapped</span> },
]

export function Policies() {
  const { params } = useRoute(), tab = (params.get('tab') ?? 'checks') as Tab, [adding, setAdding] = useState(false), analyst = useCan('analyst')
  return (
    <>
      <Head title="Policies" lead="What CloudShield looks for, and the risks somebody has accepted.">{tab === 'exceptions' && analyst && <button className="primary" onClick={() => setAdding(true)}>Add exception</button>}</Head>
      <Tabs label="Policies" value={tab} onChange={(t) => setParams({ tab: t === 'checks' ? undefined : t, page: undefined, sort: undefined })} tabs={[['checks', 'Checks'], ['exceptions', 'Exceptions'], ['techniques', 'Escalation techniques']]} />
      {tab === 'checks' ? <Checks /> : tab === 'exceptions' ? <Exceptions /> : <Techniques />}
      {adding && <Add close={() => setAdding(false)} />}
    </>
  )
}

function Checks() {
  const all = useApi<PolicyResult[]>('/policies'), cloud = useCloud(), { params } = useRoute(), [text, setText] = useState(''), area = params.get('area') ?? '', severity = params.get('severity') ?? ''
  return (
    <Load from={all} rows={12}>{(all) => {
      const shown = all.filter((p) => (!cloud || p.provider === cloud) && (!area || p.category === area) && (!severity || p.severity === severity) && `${p.id} ${p.title} ${controls(p.frameworks)}`.toLowerCase().includes(text.trim().toLowerCase()))
      return (
        <>
          <p className="note">The checks are files in the folder <code>policies</code>, read when the server starts. The same files decide about Terraform. They are changed there and reviewed like code, not here.</p>
          <div className="filters">
            <Search label="Search" value={text} onChange={setText} placeholder="Problem, ID or CIS number" />
            <Select label="Area" value={area} onChange={(v) => setParams({ area: v, page: undefined })} options={[['', 'All'], ...[...new Set(all.map((p) => p.category))].sort().map((c): [string, string] => [c, c])]} />
            <Select label="Severity" value={severity} onChange={(v) => setParams({ severity: v, page: undefined })} options={[['', 'Any'], ['critical', 'critical'], ['high', 'high'], ['medium', 'medium'], ['low', 'low']]} />
          </div>
          {shown.length ? <DataTable rows={shown} cols={COLS} id={(p) => p.id} sel={(p) => check(p.id)} file="cloudshield-policies" first="severity.asc" caption={plural(shown.length, 'check')} /> : <Empty title="No check matches" />}
        </>
      )
    }}</Load>
  )
}

function Exceptions() {
  const rows = useApi<ExceptionRow[]>('/exceptions'), analyst = useCan('analyst'), { say, fail } = useApp()
  const revoke = async (r: ExceptionRow) => {
    try {
      await api(`/exceptions/${r.id}`, { method: 'DELETE' }); refreshAll()
      const days = Math.max(1, Math.ceil((Date.parse(r.expires_at) - Date.now()) / 864e5))
      say('The exception has ended. The finding counts again.', async () => { await api('/exceptions', { body: { policy: r.policy, resource_pattern: r.resource_pattern, reason: r.reason, days } }); refreshAll() })
    } catch (e) { fail(e) }
  }
  const cols: Col<ExceptionRow>[] = [
    { key: 'title', name: 'Risk', sort: (r) => r.title, cell: (r) => <><Open sel={check(r.policy)}>{r.title}</Open><small>{r.reason}</small></> }, { key: 'resource', name: 'Resource', hide: 'md', sort: (r) => r.resource_pattern, cell: (r) => <code className="uid">{r.resource_pattern}</code> },
    { key: 'by', name: 'Accepted by', hide: 'sm', sort: (r) => r.created_by, cell: (r) => r.created_by }, { key: 'ends', name: 'Ends', sort: (r) => r.expires_at, cell: (r) => <span className="nowrap">{shortDate(r.expires_at)}</span> }, { key: 'state', name: 'State', sort: (r) => r.status, cell: (r) => <Status status={r.status} /> },
  ]
  return <Load from={rows}>{(all) => all.length === 0 ? <Empty title="Nothing has been accepted">Open a finding and choose “Accept this risk”.</Empty> : <DataTable rows={all} cols={cols} id={(r) => String(r.id)} file="cloudshield-exceptions" caption="After its end date, a finding counts again." menu={(r) => [{ text: 'Open the check', run: () => openSel(check(r.policy)) }, ...(analyst ? [{ text: 'End now', danger: true, disabled: r.status !== 'active', run: () => void revoke(r) }] : [])]} />}</Load>
}

function Techniques() {
  const all = useApi<Technique[]>('/techniques')
  return <Load from={all} rows={10}>{(all) => <><p className="note">Ways an AWS identity can give itself more rights. The engine looks for each of them and for chains made of several.</p><ul className="techniques">{all.map((t) => <li key={t.id}><b>{t.title}</b><span>{t.actions.map((a) => <code key={a}>{a}</code>)}</span></li>)}</ul></>}</Load>
}

function Add({ close }: { close: () => void }) {
  const policies = useApi<PolicyResult[]>('/policies'), [error, setError] = useState<string>(), { say } = useApp()
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    try {
      const { id } = await api<{ id: number }>('/exceptions', { body: { policy: form.get('policy'), resource_pattern: form.get('pattern'), reason: form.get('reason'), days: Number(form.get('days')) } })
      close(); refreshAll(); say('Exception added.', async () => { await api(`/exceptions/${id}`, { method: 'DELETE' }); refreshAll() })
    } catch (problem) { setError((problem as Error).message) }
  }
  return (
    <Dialog title="New exception" onClose={close}>
      <form className="inline-form" onSubmit={submit}>
        <Field label="Check">{(p) => <select {...p} name="policy" required>{policies.data?.map((x) => <option key={x.id} value={x.id}>{x.title} ({x.id})</option>)}</select>}</Field>
        <Field label="Resource ID" hint="An exact ID, or a pattern with * and ?">{(p) => <input {...p} name="pattern" required maxLength={500} spellCheck={false} />}</Field>
        <Field label="Reason" hint="At least 10 characters">{(p) => <textarea {...p} name="reason" required minLength={10} maxLength={500} rows={2} />}</Field>
        <Field label="Valid for (days)">{(p) => <input {...p} name="days" type="number" min={1} max={365} defaultValue={30} required />}</Field>
        {error && <ErrorNote>{error}</ErrorNote>}
        <div className="act"><button className="primary">Add exception</button><button type="button" onClick={close}>Cancel</button></div>
      </form>
    </Dialog>
  )
}
