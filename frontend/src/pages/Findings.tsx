import { useState } from 'react'
import { api, query } from '../api'
import { controls, longDate, plural, PROVIDERS, refreshAll, setParams, SEVERITIES, shortDate, show, typeName, useApi, useDebounced, useRoute } from '../lib'
import type { Finding, FindingDetail, Me } from '../types'
import { Code, Empty, ErrorNote, Field, Link, Load, PageHead, Route, Search, Select, SeverityTag, Sheet, Status } from '../ui'

const PAGE = 50
const CATEGORIES = ['compute', 'database', 'encryption', 'identity', 'logging', 'network', 'storage']

export function Findings({ me }: { me: Me }) {
  const { params } = useRoute()
  const get = (key: string) => params.get(key) ?? ''
  const status = params.get('status') ?? 'open'
  const page = Number(get('page')) || 0
  const [text, setText] = useState(get('q'))
  const q = useDebounced(text)
  const list = useApi<{ total: number; items: Finding[] }>('/findings' + query({ status: status === 'all' ? '' : status, severity: get('severity'), provider: get('provider'), category: get('category'), policy: get('policy'), q, limit: PAGE, offset: page * PAGE }))
  const filter = (key: string) => (value: string) => setParams({ [key]: value, page: undefined })
  return (
    <>
      <PageHead title="Findings" lead="A finding closes only when a later scan sees the setting fixed." />
      <div className="filters">
        <Search label="Search" value={text} onChange={(v) => { setText(v); setParams({ q: v, page: undefined }) }} placeholder="Name, ID or policy" />
        <Select label="Status" value={status} onChange={filter('status')} options={[['open', 'Open'], ['suppressed', 'Accepted risk'], ['resolved', 'Resolved'], ['all', 'All']]} />
        <Select label="Severity" value={get('severity')} onChange={filter('severity')} options={[['', 'Any'], ...SEVERITIES.map((s): [string, string] => [s, s])]} />
        <Select label="Cloud" value={get('provider')} onChange={filter('provider')} options={[['', 'Any'], ...Object.entries(PROVIDERS)]} />
        <Select label="Area" value={get('category')} onChange={filter('category')} options={[['', 'Any'], ...CATEGORIES.map((c): [string, string] => [c, c])]} />
        {get('policy') && <button className="quiet" onClick={() => setParams({ policy: undefined })}>Policy {get('policy')}: clear</button>}
      </div>
      <Load from={list} rows={10}>{(d) => d.items.length === 0 ? <Empty title="No finding matches these filters">{status === 'open' && !q ? 'Nothing is open here.' : 'Try another status or a shorter search.'}</Empty> : (
        <>
          <div className="scroll"><table>
            <caption>{plural(d.total, 'finding')}</caption>
            <thead><tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Cloud</th><th>Since</th><th>Status</th></tr></thead>
            <tbody>{d.items.map((f) => (
              <tr key={f.id}>
                <td><SeverityTag level={f.severity} /></td>
                <td><button className="row-link" onClick={() => setParams({ id: f.id })}>{f.title}</button></td>
                <td><b>{f.name}</b><br /><small>{typeName(f.type)}</small></td>
                <td>{PROVIDERS[f.provider]}</td><td className="nowrap">{shortDate(f.opened_at)}</td><td><Status status={f.status === 'suppressed' ? 'accepted' : f.status} /></td>
              </tr>
            ))}</tbody>
          </table></div>
          <Pager page={page} total={d.total} size={PAGE} />
        </>
      )}</Load>
      {get('id') && <FindingSheet key={get('id')} id={get('id')} me={me} />}
    </>
  )
}

export function Pager({ page, total, size }: { page: number; total: number; size: number }) {
  if (total <= size) return null
  return (
    <div className="pager">
      <button disabled={page === 0} onClick={() => setParams({ page: page > 1 ? String(page - 1) : undefined })}>Previous</button>
      <span>{page * size + 1} to {Math.min(total, (page + 1) * size)} of {total}</span>
      <button disabled={(page + 1) * size >= total} onClick={() => setParams({ page: String(page + 1) })}>Next</button>
    </div>
  )
}

function FindingSheet({ id, me }: { id: string; me: Me }) {
  const finding = useApi<FindingDetail>(`/findings/${encodeURIComponent(id)}`)
  const close = () => setParams({ id: undefined })
  return <Sheet title={finding.data?.title ?? 'Finding'} onClose={close}><Load from={finding}>{(f) => <Detail f={f} me={me} />}</Load></Sheet>
}

const OPERATORS: Record<string, string> = { eq: '', ne: 'not', gt: 'more than', gte: 'at least', lt: 'less than', lte: 'at most', in: 'one of', not_in: 'none of', contains: 'contains', not_contains: 'must not contain' }

/** "gte 7" in the policy language becomes "at least 7". */
function expectation(rule: string) {
  const [operator = '', ...rest] = rule.split(' ')
  const value = rest.join(' ').replace(/^(True|False|None)$/, (word) => (word === 'None' ? 'none' : word.toLowerCase()))
  if (operator === 'empty') return value === 'true' ? 'empty' : 'not empty'
  return `${OPERATORS[operator] ?? operator} ${value}`.trim()
}

function Detail({ f, me }: { f: FindingDetail; me: Me }) {
  const [note, setNote] = useState<string>()
  const [error, setError] = useState<string>()
  const [accepting, setAccepting] = useState(false)
  const p = f.policy_detail
  const canAct = me.role !== 'viewer' && f.status !== 'resolved'
  const simulate = async () => {
    setError(undefined)
    try {
      setNote((await api<{ note: string }>(`/findings/${f.id}/simulate-fix`, { method: 'POST' })).note)
    } catch (e) { setError((e as Error).message) }
  }
  return (
    <>
      <p className="facts"><SeverityTag level={f.severity} /><Status status={f.status === 'suppressed' ? 'accepted' : f.status} /><span>{f.policy}</span>{controls(p?.frameworks) && <span>{controls(p?.frameworks)}</span>}</p>
      <p><Link to={`/inventory?account=${f.account}&uid=${encodeURIComponent(f.uid)}`}><b>{f.name}</b></Link> <span className="muted">{typeName(f.type)}, {f.region}, account {f.account_id}</span><br /><code className="uid">{f.uid}</code></p>
      {f.exception && <p className="callout">Accepted until {shortDate(f.exception.expires_at)} by {f.exception.created_by}: {f.exception.reason}</p>}
      <h3>Why it matters</h3><p>{p?.rationale}</p>
      <h3>{f.status === 'resolved' ? 'What the last failing scan saw' : 'What the scan saw'}</h3>
      <table className="plain"><thead><tr><th>Setting</th><th>Value</th><th>Expected</th></tr></thead><tbody>
        {f.evidence.map((e, i) => <tr key={i}><td><code>{e.path}</code></td><td><code>{show(e.actual)}</code></td><td><code>{expectation(e.expected.replace(e.path, '').trim())}</code></td></tr>)}
      </tbody></table>
      {f.attack_paths.length > 0 && <><h3>Attack paths through this resource</h3><ul className="route-list">{f.attack_paths.slice(0, 3).map((a) => <li key={a.id}><span className={`path-score ${a.level}`}><b>{a.score}</b>{a.level}</span><Route path={a} compact /></li>)}</ul></>}
      {p && <>
        <h3>How to fix it</h3><p>{p.remediation.summary}</p>
        <p className="note">CloudShield only shows these commands. It never runs them. Replace the names in capitals.</p>
        {p.remediation.cli && <Code label="Command line" text={p.remediation.cli} />}
        {p.remediation.terraform && <Code label="Terraform" text={p.remediation.terraform} />}
      </>}
      {canAct && (
        <div className="act">
          {f.can_simulate_fix && !note && <button className="primary" onClick={simulate}>Apply this fix to the demo data</button>}
          {f.status === 'open' && !accepting && <button onClick={() => setAccepting(true)}>Accept this risk</button>}
        </div>
      )}
      {note && <p className="callout" role="status">{note}</p>}
      {error && <ErrorNote>{error}</ErrorNote>}
      {accepting && <Accept f={f} done={() => { setAccepting(false); refreshAll() }} />}
      <h3>History</h3>
      <ul className="rows">{f.events.map((e, i) => <li key={i}><span><span className={`event ${e.event}`}>{e.event}</span> {e.reason}</span><span className="muted">scan {e.scan}, {longDate(e.at)}</span></li>)}</ul>
    </>
  )
}

function Accept({ f, done }: { f: FindingDetail; done: () => void }) {
  const [error, setError] = useState<string>()
  return (
    <form className="inline-form" onSubmit={async (e) => {
      e.preventDefault()
      const form = new FormData(e.currentTarget)
      try {
        await api('/exceptions', { body: { policy: f.policy, resource_pattern: f.uid, reason: form.get('reason'), days: Number(form.get('days')) } })
        done()
      } catch (problem) { setError((problem as Error).message) }
    }}>
      <Field label="Reason" hint="At least 10 characters. It appears in the compliance report.">{(p) => <textarea {...p} name="reason" minLength={10} maxLength={500} required rows={2} />}</Field>
      <Field label="Valid for (days)">{(p) => <input {...p} name="days" type="number" min={1} max={365} defaultValue={30} required />}</Field>
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="act"><button className="primary">Accept until then</button></div>
    </form>
  )
}
