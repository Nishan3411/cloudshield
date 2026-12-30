import { Glyph } from '../iso/glyphs'
import { plural, PROVIDERS, resource, setParams, useApi, useCloud, useRoute } from '../lib'
import type { StorageRow } from '../types'
import { DataTable, Empty, Head, Load, Open, Select, type Col } from '../ui'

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

const words = (v: unknown) => (v === true ? 'yes' : v === false ? 'no' : v === null || v === undefined ? '' : typeof v === 'string' ? v : 'not readable')
const COLS: Col<StorageRow>[] = [
  { key: 'name', name: 'Name', sort: (r) => r.name, cell: (r) => <span className="with-glyph"><Glyph kind="aws.s3.bucket" /><span><Open sel={resource(r.account, r.uid)}>{r.name}</Open><small>{PROVIDERS[r.provider]}, {r.region}</small></span></span> },
  { key: 'exposure', name: 'Exposure', sort: (r) => (r.exposure.public === true ? 0 : r.exposure.public ? 1 : 2), text: (r) => (r.exposure.public === true ? 'public' : r.exposure.public ? 'not readable' : 'private'), cell: (r) => <Exposure row={r} /> },
  { key: 'sensitivity', name: 'Sensitivity', hide: 'sm', sort: (r) => r.sensitivity, cell: (r) => <><span className="meter" aria-hidden="true"><i style={{ width: `${r.sensitivity * 100}%` }} /></span> {Math.round(r.sensitivity * 100)}%<small>{r.sensitivity_reason}</small></> },
  { key: 'guard', name: 'Public access guard', hide: 'md', text: (r) => words(r.guard), cell: (r) => <Yes value={r.guard} /> },
  { key: 'tls', name: 'TLS only', hide: 'md', text: (r) => words(r.tls_only), cell: (r) => <Yes value={r.tls_only} good="required" bad="not required" /> },
  { key: 'encryption', name: 'Encryption', hide: 'md', text: (r) => r.encryption ?? 'none', cell: (r) => r.encryption ?? 'none' },
  { key: 'recovery', name: 'Recovery', hide: 'md', text: (r) => words(r.versioning), cell: (r) => <Yes value={r.versioning} /> },
  { key: 'log', name: 'Access log', hide: 'md', text: (r) => words(r.logging), cell: (r) => <Yes value={r.logging} /> },
]

export function Storage() {
  const rows = useApi<StorageRow[]>('/storage'), cloud = useCloud(), { params } = useRoute(), only = params.get('exposure') ?? ''
  return (
    <>
      <Head title="Storage" lead="Whether anyone on the internet can get in, after access lists, policies and blocks are combined." />
      <div className="filters"><Select label="Exposure" value={only} onChange={(v) => setParams({ exposure: v, page: undefined })} options={[['', 'All'], ['public', 'Public'], ['private', 'Private']]} /></div>
      <Load from={rows} rows={10}>{(every) => {
        const all = every.filter((r) => (!cloud || r.provider === cloud) && (!only || (r.exposure.public === true) === (only === 'public')))
        return all.length === 0 ? <Empty title="No storage was found">{every.length ? 'Change the filters.' : 'Buckets and storage accounts appear here after a scan.'}</Empty> : <DataTable rows={all} cols={COLS} id={(r) => r.uid} sel={(r) => resource(r.account, r.uid)} file="cloudshield-storage" caption={`${plural(all.length, 'store')}, ${all.filter((r) => r.exposure.public === true).length} public`} />
      }}</Load>
      <p className="note">Recovery means object versioning on AWS and Google Cloud and soft delete on Azure. Sensitivity comes from tags first and from the name when there is no tag. File contents are never read.</p>
    </>
  )
}
