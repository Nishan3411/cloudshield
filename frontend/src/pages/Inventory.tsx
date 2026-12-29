import { useState } from 'react'
import { query } from '../api'
import { longDate, plural, PROVIDERS, setParams, show, typeName, useApi, useDebounced, useRoute } from '../lib'
import type { ResourceDetail, ResourceRow } from '../types'
import { Empty, Link, Load, PageHead, Search, Select, SeverityMark, SeverityTag, Sheet, Status } from '../ui'
import { Pager } from './Findings'

const PAGE = 50

export function Inventory() {
  const { params } = useRoute()
  const get = (key: string) => params.get(key) ?? ''
  const [text, setText] = useState(get('q'))
  const q = useDebounced(text)
  const page = Number(get('page')) || 0
  const list = useApi<{ total: number; items: ResourceRow[]; types: { provider: string; type: string; count: number }[] }>('/resources' + query({ provider: get('provider'), type: get('type'), q, deleted: get('deleted') === '1', limit: PAGE, offset: page * PAGE }))
  const filter = (key: string) => (value: string) => setParams({ [key]: value, page: undefined })
  const types = (list.data?.types ?? []).filter((t) => !get('provider') || t.provider === get('provider'))
  return (
    <>
      <PageHead title="Inventory" lead="Every resource with its configuration history." />
      <div className="filters">
        <Search label="Search" value={text} onChange={(v) => { setText(v); setParams({ q: v, page: undefined }) }} placeholder="Name, ID or tag" />
        <Select label="Cloud" value={get('provider')} onChange={(v) => setParams({ provider: v, type: undefined, page: undefined })} options={[['', 'All'], ...Object.entries(PROVIDERS)]} />
        <Select label="Type" value={get('type')} onChange={filter('type')} options={[['', 'All'], ...types.map((t): [string, string] => [t.type, `${typeName(t.type)} (${t.count})`])]} />
        <Select label="Show" value={get('deleted')} onChange={filter('deleted')} options={[['', 'Existing'], ['1', 'Deleted']]} />
      </div>
      <Load from={list} rows={10}>{(d) => d.items.length === 0 ? <Empty title={get('deleted') ? 'No deleted resource' : 'No resource matches'}>{get('deleted') ? 'Resources that disappear between scans are kept here.' : 'Change the filters, or run a scan if the inventory is empty.'}</Empty> : (
        <>
          <div className="scroll"><table>
            <caption>{plural(d.total, 'resource')}</caption>
            <thead><tr><th>Name</th><th>Type</th><th>Cloud</th><th>Region</th><th className="num">Open findings</th><th className="num">Versions</th></tr></thead>
            <tbody>{d.items.map((r) => (
              <tr key={r.account + r.uid}>
                <td><button className="row-link" onClick={() => setParams({ account: String(r.account), uid: r.uid })}>{r.name}</button></td>
                <td>{typeName(r.type)}</td><td>{PROVIDERS[r.provider]}</td><td>{r.region}</td><td className="num">{r.open_findings || <span className="muted">0</span>}</td><td className="num">{r.versions}</td>
              </tr>
            ))}</tbody>
          </table></div>
          <Pager page={page} total={d.total} size={PAGE} />
        </>
      )}</Load>
      {get('uid') && <ResourceSheet key={get('uid')} account={get('account')} uid={get('uid')} />}
    </>
  )
}

const OUTCOME: Record<string, string> = { pass: 'passes', fail: 'fails', unknown: 'not readable', not_applicable: 'does not apply' }

function ResourceSheet({ account, uid }: { account: string; uid: string }) {
  const resource = useApi<ResourceDetail>('/resource' + query({ account, uid }))
  return (
    <Sheet title={resource.data?.name ?? 'Resource'} onClose={() => setParams({ uid: undefined, account: undefined })}>
      <Load from={resource}>{(r) => (
        <>
          <p><span className="muted">{typeName(r.type)}, {PROVIDERS[r.provider]}, {r.region}, account {r.account_id}</span><br /><code className="uid">{r.uid}</code></p>
          {r.deleted_scan && <p className="callout">Gone since scan {r.deleted_scan}. This is its last known state.</p>}
          {r.sensitivity && <p>Sensitivity <b>{Math.round(r.sensitivity.level * 100)}%</b> <span className="muted">{r.sensitivity.reason}</span></p>}
          <p className="act"><Link className="button" to={`/map?root=${encodeURIComponent(r.uid)}`}>Show on the map</Link></p>
          {r.findings.length > 0 && <><h3>Findings</h3><ul className="rows">{r.findings.map((f) => <li key={f.id}><Link to={`/findings?id=${f.id}`}><SeverityMark level={f.severity} />{f.title}</Link><Status status={f.status === 'suppressed' ? 'accepted' : f.status} /></li>)}</ul></>}
          <h3>History</h3>
          <ul className="changes">{r.history.map((h) => (
            <li key={h.scan}><b>{h.change}</b> <span className="muted">scan {h.scan}, {longDate(h.at)}</span>
              {h.fields.map((f) => <div key={f.path} className="diff"><code>{f.path}</code><del>{show(f.before)}</del><ins>{show(f.after)}</ins></div>)}
            </li>
          ))}</ul>
          <h3>Checks</h3>
          <ul className="rows">{r.checks.map((c) => <li key={c.policy}><span><SeverityTag level={c.severity} /> {c.title}</span><span className={c.outcome === 'fail' ? 'bad' : c.outcome === 'pass' ? 'ok' : 'muted'}>{OUTCOME[c.outcome]}</span></li>)}</ul>
          <h3>Configuration</h3>
          <pre className="json" tabIndex={0}>{JSON.stringify(r.config, null, 2)}</pre>
          {Object.keys(r.derived).length > 0 && <><h3>Computed from it</h3><pre className="json" tabIndex={0}>{JSON.stringify(r.derived, null, 2)}</pre></>}
          {Object.keys(r.tags).length > 0 && <><h3>Tags</h3><table className="plain"><tbody>{Object.entries(r.tags).map(([k, v]) => <tr key={k}><th scope="row">{k}</th><td>{v}</td></tr>)}</tbody></table></>}
        </>
      )}</Load>
    </Sheet>
  )
}
