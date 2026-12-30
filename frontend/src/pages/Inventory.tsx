import { useState } from 'react'
import { query } from '../api'
import { useApp } from '../context'
import { Glyph } from '../iso/glyphs'
import { carry, navigate, openSel, plural, PROVIDERS, resource, setParams, typeName, useApi, useCloud, useDebounced, useRoute } from '../lib'
import type { ResourceRow } from '../types'
import { DataTable, Empty, Head, Load, Open, SavedViews, Search, Select, type Col } from '../ui'

const COLS: Col<ResourceRow>[] = [
  { key: 'name', name: 'Name', sort: (r) => r.name, cell: (r) => <span className="with-glyph"><Glyph kind={r.type} /><span><Open sel={resource(r.account, r.uid)}>{r.name}</Open><small className="only-sm">{typeName(r.type)}</small></span></span> },
  { key: 'type', name: 'Type', hide: 'sm', sort: (r) => typeName(r.type), cell: (r) => typeName(r.type) },
  { key: 'cloud', name: 'Cloud', hide: 'md', sort: (r) => PROVIDERS[r.provider] ?? '', cell: (r) => PROVIDERS[r.provider] },
  { key: 'region', name: 'Region', hide: 'md', sort: (r) => r.region, cell: (r) => r.region },
  { key: 'owner', name: 'Owner', hide: 'md', sort: (r) => r.tags.owner ?? '', cell: (r) => r.tags.owner ?? <span className="muted">not tagged</span> },
  { key: 'findings', name: 'Findings', num: true, sort: (r) => r.open_findings, cell: (r) => r.open_findings || <span className="muted">0</span> },
  { key: 'versions', name: 'Changes', num: true, hide: 'sm', sort: (r) => r.versions - 1, cell: (r) => r.versions - 1 || <span className="muted">0</span> },
]

export function Inventory() {
  const { params } = useRoute(), get = (k: string) => params.get(k) ?? '', cloud = useCloud(), { say } = useApp()
  const [text, setText] = useState(get('q')), q = useDebounced(text)
  const list = useApi<{ total: number; items: ResourceRow[]; types: { provider: string; type: string; count: number }[] }>('/resources' + query({ provider: cloud, type: get('type'), q, deleted: get('deleted') === '1', limit: 500 }))
  const types = (list.data?.types ?? []).filter((t) => !cloud || t.provider === cloud), filter = (key: string) => (value: string) => setParams({ [key]: value, page: undefined })
  return (
    <>
      <Head title="Inventory" lead="Every resource with its configuration and everything that changed in it." />
      <SavedViews page="inventory" standard={[['Everything', ''], ['Buckets', 'type=aws.s3.bucket'], ['Roles', 'type=aws.iam.role'], ['Deleted', 'deleted=1']]} />
      <div className="filters">
        <Search label="Search" value={text} onChange={(v) => { setText(v); setParams({ q: v, page: undefined }) }} placeholder="Name, ID or tag" />
        <Select label="Type" value={get('type')} onChange={filter('type')} options={[['', 'All'], ...types.map((t): [string, string] => [t.type, `${typeName(t.type)} (${t.count})`])]} />
        <Select label="Show" value={get('deleted')} onChange={filter('deleted')} options={[['', 'Existing'], ['1', 'Deleted']]} />
      </div>
      <Load from={list} rows={10}>{(d) => d.items.length === 0 ? <Empty title={get('deleted') ? 'No deleted resource' : 'No resource matches'}>{get('deleted') ? 'Resources that disappear between scans are kept here.' : 'Change the filters, or run a scan if the inventory is empty.'}</Empty> : (
        <DataTable rows={d.items} cols={COLS} id={(r) => r.account + r.uid} sel={(r) => resource(r.account, r.uid)} file="cloudshield-inventory" caption={<>{plural(d.total, 'resource')}{d.total > d.items.length && `, the first ${d.items.length} are shown`}</>}
          menu={(r) => [{ text: 'Open', run: () => openSel(resource(r.account, r.uid)) }, { text: 'Show in the graph', run: () => navigate(carry(`/graph?root=${encodeURIComponent(r.uid)}`)) }, { text: 'Show its findings', run: () => navigate(carry(`/findings?status=all&q=${encodeURIComponent(r.name)}`)) }, { text: 'Copy the ID', run: () => void navigator.clipboard.writeText(r.uid).then(() => say('Copied.'), () => say('Copying was not allowed.')) }]} />
      )}</Load>
    </>
  )
}
