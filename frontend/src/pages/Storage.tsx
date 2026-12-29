import { plural, PROVIDERS, useApi } from '../lib'
import type { StorageRow } from '../types'
import { Empty, Link, Load, PageHead } from '../ui'

const Yes = ({ value, good = 'on', bad = 'off' }: { value: unknown; good?: string; bad?: string }) =>
  value === true ? <span className="ok">{good}</span> : value === false ? <span className="bad">{bad}</span> : value === null || value === undefined ? <span className="muted">n/a</span> : <span className="muted">not readable</span>

function Exposure({ row }: { row: StorageRow }) {
  const e = row.exposure
  if (typeof e.public === 'object' && e.public) return <span className="muted">not readable</span>
  if (e.public) {
    const what = row.provider === 'aws' ? [e.public_read && 'read', e.public_list && 'list', e.public_write && 'write'].filter(Boolean).join(', ') : 'read'
    const via = e.via?.join(' and ') || e.containers?.join(', ') || e.roles?.join(', ')
    return <span className="exposed"><b>Public</b><small>{what}{via && ` via ${via}`}</small></span>
  }
  return <span><b>Private</b>{e.blocked_grants?.length ? <small>a public {e.blocked_grants.join(' and ')} is blocked</small> : null}</span>
}

export function Storage() {
  const rows = useApi<StorageRow[]>('/storage')
  return (
    <>
      <PageHead title="Storage" lead="Whether anyone on the internet can get in, after access lists, policies and blocks are combined." />
      <Load from={rows} rows={10}>{(all) => all.length === 0 ? <Empty title="No storage was found">Buckets and storage accounts appear here after a scan.</Empty> : (
        <div className="scroll"><table>
          <caption>{plural(all.length, 'store')}, {all.filter((r) => r.exposure.public === true).length} public</caption>
          <thead><tr><th>Name</th><th>Exposure</th><th>Sensitivity</th><th>Public access guard</th><th>TLS only</th><th>Encryption</th><th>Recovery</th><th>Access log</th></tr></thead>
          <tbody>{all.map((r) => (
            <tr key={r.uid} className={r.exposure.public === true ? 'exposed-row' : undefined}>
              <td><Link to={`/inventory?account=${r.account}&uid=${encodeURIComponent(r.uid)}`}><b>{r.name}</b></Link><br /><small>{PROVIDERS[r.provider]}, {r.region}</small></td>
              <td><Exposure row={r} /></td>
              <td><span className="meter" title={r.sensitivity_reason}><i style={{ width: `${r.sensitivity * 100}%` }} /></span> {Math.round(r.sensitivity * 100)}%<br /><small>{r.sensitivity_reason}</small></td>
              <td><Yes value={r.guard} /></td><td><Yes value={r.tls_only} good="required" bad="not required" /></td><td>{r.encryption ?? 'none'}</td><td><Yes value={r.versioning} /></td><td><Yes value={r.logging} /></td>
            </tr>
          ))}</tbody>
        </table></div>
      )}</Load>
      <p className="note">Recovery means object versioning on AWS and Google Cloud and soft delete on Azure. Sensitivity comes from tags first and from the name when there is no tag. File contents are never read.</p>
    </>
  )
}
