import { useState } from 'react'
import { check, plural, PROVIDERS, setParams, useApi, useCloud, useRoute } from '../lib'
import type { PolicyResult } from '../types'
import { Block, DataTable, Empty, Head, Link, Load, Open, Search, Select, SeverityTag, Tabs, type Col } from '../ui'

const RESULT: Record<PolicyResult['status'], string> = { fail: 'Failing', accepted: 'Accepted risk', unknown: 'Not readable', pass: 'Passing', no_resources: 'No resources' }
const RANK: Record<PolicyResult['status'], number> = { fail: 0, unknown: 1, accepted: 2, pass: 3, no_resources: 4 }
const BENCHMARKS: Record<string, { name: string; provider: string; sections: Record<string, string> }> = {
  cis_aws_3_0: { name: 'CIS AWS 3.0', provider: 'aws', sections: { 1: 'Identity and access', 2: 'Storage', 3: 'Logging', 4: 'Monitoring', 5: 'Networking' } },
  cis_azure_2_0: { name: 'CIS Azure 2.0', provider: 'azure', sections: { 1: 'Identity and access', 2: 'Defender', 3: 'Storage accounts', 4: 'Databases', 5: 'Logging and monitoring', 6: 'Networking', 7: 'Virtual machines', 8: 'Key vault', 9: 'App service' } },
  cis_gcp_2_0: { name: 'CIS Google Cloud 2.0', provider: 'gcp', sections: { 1: 'Identity and access', 2: 'Logging and monitoring', 3: 'Networking', 4: 'Virtual machines', 5: 'Storage', 6: 'Cloud SQL', 7: 'BigQuery' } },
}
const Sign = ({ s }: { s: PolicyResult['status'] }) => <svg className={`sign ${s}`} viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2.200" aria-hidden="true">{s === 'pass' ? <path d="M3 8.500 6.500 12 13 4.500" /> : s === 'fail' ? <path d="M4 4l8 8M12 4l-8 8" /> : s === 'accepted' ? <path d="M3 6h10M3 10h10" /> : s === 'unknown' ? <path d="M5.500 6a2.500 2.500 0 1 1 3.700 2.200C8.300 8.700 8 9.200 8 10M8 12.500v.3" /> : <path d="M5 8h6" />}</svg>
const COLS: Col<PolicyResult>[] = [
  { key: 'title', name: 'Check', sort: (p) => p.title, cell: (p) => <><Open sel={check(p.id)}>{p.title}</Open><small>{p.id}</small></> },
  { key: 'severity', name: 'Severity', hide: 'sm', sort: (p) => ({ critical: 0, high: 1, medium: 2, low: 3 })[p.severity], text: (p) => p.severity, cell: (p) => <SeverityTag level={p.severity} /> },
  { key: 'pass', name: 'Pass', num: true, hide: 'md', sort: (p) => p.passed, cell: (p) => p.passed },
  { key: 'fail', name: 'Fail', num: true, sort: (p) => p.failed, cell: (p) => (p.failed ? <Link to={`/findings?policy=${p.id}`}>{p.failed}</Link> : 0) },
  { key: 'unknown', name: 'Unknown', num: true, hide: 'md', sort: (p) => p.unknown, cell: (p) => p.unknown },
  { key: 'result', name: 'Result', sort: (p) => RANK[p.status], text: (p) => RESULT[p.status], cell: (p) => <span className={`result ${p.status}`}><Sign s={p.status} />{RESULT[p.status]}</span> },
]

export function Compliance() {
  const policies = useApi<PolicyResult[]>('/policies'), { params } = useRoute(), cloud = useCloud(), [text, setText] = useState('')
  const fromCloud = Object.keys(BENCHMARKS).find((b) => BENCHMARKS[b]!.provider === cloud), tab = params.get('benchmark') ?? fromCloud ?? 'cis_aws_3_0', result = params.get('result') ?? ''
  return (
    <>
      <Head title="Compliance" lead="Results of the last scan, ordered by the CIS control they belong to."><Link className="button" to="/reports">Reports</Link></Head>
      <Tabs label="Benchmark" value={tab} onChange={(t) => setParams({ benchmark: t, page: undefined })} tabs={[...Object.entries(BENCHMARKS).map(([k, b]): [string, string] => [k, b.name]), ['all', 'Every check']]} />
      <Load from={policies} rows={12}>{(all) => tab === 'all' ? <All all={all} text={text} setText={setText} result={result} cloud={cloud} /> : <Benchmark id={tab} all={all} />}</Load>
      <p className="note">Control numbers are for orientation. This is not a certification, and CloudShield is not affiliated with the Center for Internet Security. Controls without a check are not listed.</p>
    </>
  )
}

function Benchmark({ id, all }: { id: string; all: PolicyResult[] }) {
  const b = BENCHMARKS[id] ?? BENCHMARKS.cis_aws_3_0!, controls = new Map<string, PolicyResult[]>()
  for (const p of all) for (const c of p.frameworks[id] ?? []) controls.set(c, [...(controls.get(c) ?? []), p])
  const worst = (list: PolicyResult[]) => list.map((p) => p.status).sort((a, b) => RANK[a] - RANK[b])[0]!
  const list = [...controls].map(([c, checks]) => ({ c, checks, status: worst(checks) })).sort((x, y) => x.c.localeCompare(y.c, undefined, { numeric: true })), of = (s: PolicyResult['status']) => list.filter((x) => x.status === s).length
  const unmapped = all.filter((p) => p.provider === b.provider && !p.frameworks[id]?.length).length
  if (!list.length) return <Empty title="No check is mapped to this benchmark" />
  return (
    <>
      <div className="control-sum"><p><b>{of('pass')}</b> of {plural(list.length, 'covered control')} pass</p><span className="control-bar" role="img" aria-label={(Object.keys(RESULT) as PolicyResult['status'][]).filter(of).map((s) => `${of(s)} ${RESULT[s].toLowerCase()}`).join(', ')}>{(Object.keys(RANK) as PolicyResult['status'][]).filter(of).map((s) => <i key={s} className={s} style={{ flexGrow: of(s) }} />)}</span><ul className="legend">{(Object.keys(RANK) as PolicyResult['status'][]).filter(of).map((s) => <li key={s} className={`result ${s}`}><Sign s={s} />{RESULT[s]} <b>{of(s)}</b></li>)}</ul></div>
      {[...new Set(list.map((x) => x.c.split('.')[0]!))].map((s) => (
        <Block key={s} title={<>{s} {b.sections[s] ?? ''}</>} className="section">
          <ul className="controls">{list.filter((x) => x.c.split('.')[0] === s).map((x) => <li key={x.c} className={x.status}><p><Sign s={x.status} /><b>{x.c}</b><span className="sr-only">{RESULT[x.status]}</span></p>{x.checks.map((p) => <span key={p.id}><Open sel={check(p.id)}>{p.title}</Open>{p.failed > 0 && <small>{p.failed} of {p.failed + p.passed + p.suppressed} fail</small>}</span>)}</li>)}</ul>
        </Block>
      ))}
      {unmapped > 0 && <p>{plural(unmapped, 'more check looks', 'more checks look')} at {PROVIDERS[b.provider]} without a certain match in this benchmark. <button className="row-link" onClick={() => setParams({ benchmark: 'all' })}>Show every check</button></p>}
    </>
  )
}

function All({ all, text, setText, result, cloud }: { all: PolicyResult[]; text: string; setText: (t: string) => void; result: string; cloud: string }) {
  const shown = all.filter((p) => (!cloud || p.provider === cloud) && (!result || p.status === result) && `${p.id} ${p.title}`.toLowerCase().includes(text.trim().toLowerCase()))
  return (
    <>
      <div className="filters"><Search label="Search" value={text} onChange={setText} placeholder="Title or ID" /><Select label="Result" value={result} onChange={(v) => setParams({ result: v, page: undefined })} options={[['', 'All'], ...Object.entries(RESULT)]} /></div>
      {shown.length ? <DataTable rows={shown} cols={COLS} id={(p) => p.id} sel={(p) => check(p.id)} file="cloudshield-checks" first="result.asc" caption={`${plural(shown.length, 'check')}, ${shown.filter((p) => p.status === 'fail').length} failing`} /> : <Empty title="No check matches" />}
    </>
  )
}
