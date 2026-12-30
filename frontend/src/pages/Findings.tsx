import { useState, type FormEvent } from 'react'
import { api, query } from '../api'
import { useApp, useCan } from '../context'
import { finding, openSel, plural, PROVIDERS, refreshAll, resource, setParams, SEVERITIES, shortDate, typeName, useApi, useCloud, useDebounced, useRoute } from '../lib'
import type { Finding, PlanInfo } from '../types'
import { DataTable, Dialog, Empty, ErrorNote, Field, Head, Load, Open, SavedViews, Search, Select, SeverityTag, Status, type Col, type Item } from '../ui'

const CATEGORIES = ['compute', 'database', 'encryption', 'identity', 'logging', 'network', 'storage'], RANK = { critical: 0, high: 1, medium: 2, low: 3 }
const COLS: Col<Finding>[] = [
  { key: 'severity', name: 'Severity', sort: (f) => RANK[f.severity], text: (f) => f.severity, cell: (f) => <SeverityTag level={f.severity} /> },
  { key: 'title', name: 'Finding', sort: (f) => f.title, cell: (f) => <><Open sel={finding(f.id)}>{f.title}</Open><small className="only-sm">{f.name}</small></> },
  { key: 'name', name: 'Resource', hide: 'sm', sort: (f) => f.name, cell: (f) => <>{f.name}<small>{typeName(f.type)}</small></> },
  { key: 'cloud', name: 'Cloud', hide: 'md', sort: (f) => PROVIDERS[f.provider] ?? '', cell: (f) => PROVIDERS[f.provider] },
  { key: 'since', name: 'Since', hide: 'md', sort: (f) => f.opened_at, cell: (f) => <span className="nowrap">{shortDate(f.opened_at)}</span> },
  { key: 'status', name: 'Status', hide: 'md', sort: (f) => f.status, cell: (f) => <Status status={f.status === 'suppressed' ? 'accepted' : f.status} /> },
]

export function Findings() {
  const { params } = useRoute(), get = (k: string) => params.get(k) ?? '', cloud = useCloud(), status = params.get('status') ?? 'open'
  const [text, setText] = useState(get('q')), q = useDebounced(text), [picked, setPicked] = useState(new Set<string>()), [accepting, setAccepting] = useState<Finding[] | null>(null)
  const { plan, setPlan, say } = useApp(), analyst = useCan('analyst')
  const list = useApi<{ total: number; items: Finding[] }>('/findings' + query({ status: status === 'all' ? '' : status, severity: get('severity'), provider: cloud, category: get('category'), policy: get('policy'), q, limit: 500 })), info = useApi<PlanInfo>('/plan')
  const filter = (key: string) => (value: string) => { setPicked(new Set()); setParams({ [key]: value, page: undefined }) }
  const can = new Set(info.data?.available.map((f) => f.id)), chosen = (list.data?.items ?? []).filter((f) => picked.has(f.id)), plannable = chosen.filter((f) => can.has(f.id) && !plan.includes(f.id))
  const add = (ids: string[]) => { setPlan([...new Set([...plan, ...ids])]); say(`${plural(ids.length, 'finding')} added to the plan. Nothing has changed yet.`) }
  const menu = (f: Finding): Item[] => [
    { text: 'Open', run: () => openSel(finding(f.id)) }, { text: 'Open the resource', run: () => openSel(resource(f.account, f.uid)) },
    { text: plan.includes(f.id) ? 'Remove from the plan' : 'Add to the plan', disabled: !can.has(f.id), run: () => (plan.includes(f.id) ? setPlan(plan.filter((x) => x !== f.id)) : add([f.id])) },
    { text: 'Show all with this problem', run: () => setParams({ policy: f.policy, page: undefined }) },
    ...(analyst && f.status === 'open' ? [{ text: 'Accept this risk', run: () => setAccepting([f]) }] : []),
    { text: 'Copy the resource ID', run: () => void navigator.clipboard.writeText(f.uid).then(() => say('Copied.'), () => say('Copying was not allowed.')) },
  ]
  return (
    <>
      <Head title="Findings" lead="A finding closes only when a later scan sees the setting fixed." />
      <SavedViews page="findings" standard={[['Open', ''], ['Serious', 'severity=critical'], ['Accepted', 'status=suppressed'], ['Resolved', 'status=resolved']]} />
      <div className="filters">
        <Search label="Search" value={text} onChange={(v) => { setText(v); setParams({ q: v, page: undefined }) }} placeholder="Name, ID or check" />
        <Select label="Status" value={status} onChange={(v) => filter('status')(v === 'open' ? '' : v)} options={[['open', 'Open'], ['suppressed', 'Accepted risk'], ['resolved', 'Resolved'], ['all', 'All']]} />
        <Select label="Severity" value={get('severity')} onChange={filter('severity')} options={[['', 'Any'], ...SEVERITIES.map((s): [string, string] => [s, s])]} />
        <Select label="Area" value={get('category')} onChange={filter('category')} options={[['', 'Any'], ...CATEGORIES.map((c): [string, string] => [c, c])]} />
        {get('policy') && <button onClick={() => setParams({ policy: undefined })}>Only {get('policy')}: show all</button>}
      </div>
      <Load from={list} rows={10}>{(d) => d.items.length === 0 ? <Empty title="No finding matches">{status === 'open' && !q ? 'Nothing is open here.' : 'Try another status or a shorter search.'}</Empty> : (
        <DataTable rows={d.items} cols={COLS} id={(f) => f.id} sel={(f) => finding(f.id)} menu={menu} file="cloudshield-findings" caption={<>{plural(d.total, 'finding')}{d.total > d.items.length && `, the first ${d.items.length} are shown`}</>}
          pick={analyst ? { set: picked, onChange: setPicked, can: (f) => f.status === 'open', label: (f) => `${f.title}, ${f.name}` } : undefined} />
      )}</Load>
      {chosen.length > 0 && (
        <div className="bulk" role="region" aria-label="Selected findings"><b>{chosen.length} selected</b>
          <button className="primary" disabled={!plannable.length} title={plannable.length ? undefined : 'No simulated fix exists for these, or they are planned already'} onClick={() => { add(plannable.map((f) => f.id)); setPicked(new Set()) }}>Add {plannable.length || ''} to the plan</button>
          <button onClick={() => setAccepting(chosen)}>Accept the risk</button><button className="quiet" onClick={() => setPicked(new Set())}>Clear</button>
        </div>
      )}
      {accepting && <AcceptMany list={accepting} close={() => { setAccepting(null); setPicked(new Set()) }} />}
    </>
  )
}

function AcceptMany({ list, close }: { list: Finding[]; close: () => void }) {
  const [error, setError] = useState<string>(), [busy, setBusy] = useState(false), { say } = useApp()
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget), made: number[] = [], undo = async () => { for (const id of made) await api(`/exceptions/${id}`, { method: 'DELETE' }); refreshAll() }
    setBusy(true); setError(undefined)
    try {
      for (const f of list) made.push((await api<{ id: number }>('/exceptions', { body: { policy: f.policy, resource_pattern: f.uid, reason: form.get('reason'), days: Number(form.get('days')) } })).id)
      close(); refreshAll(); say(`${plural(made.length, 'risk')} accepted for ${String(form.get('days'))} days.`, undo)
    } catch (problem) { if (made.length) await undo().catch(() => {}); setError(`${(problem as Error).message} Nothing was accepted.`); setBusy(false) }
  }
  return (
    <Dialog title={list.length === 1 ? 'Accept this risk' : `Accept ${list.length} risks`} onClose={close}>
      <p>The {list.length === 1 ? 'finding stops' : 'findings stop'} counting until the end date. An attack path stays open, because signing off a risk stops nobody from using it.</p>
      <form className="inline-form" onSubmit={submit}>
        <Field label="Reason" hint="At least 10 characters. It appears in the compliance report.">{(p) => <textarea {...p} name="reason" minLength={10} maxLength={500} required rows={3} autoFocus />}</Field>
        <Field label="Valid for (days)">{(p) => <input {...p} name="days" type="number" min={1} max={365} defaultValue={30} required />}</Field>
        {error && <ErrorNote>{error}</ErrorNote>}
        <div className="act"><button className="primary" disabled={busy}>{busy ? 'Saving' : 'Accept until then'}</button><button type="button" onClick={close}>Cancel</button></div>
      </form>
    </Dialog>
  )
}
