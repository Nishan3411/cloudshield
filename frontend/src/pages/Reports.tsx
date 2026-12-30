import { api } from '../api'
import { useApp } from '../context'
import { longDate, plural, save, toCsv, typeName, useApi } from '../lib'
import type { AttackPath, Finding, Overview, PolicyResult, ResourceRow } from '../types'
import { Block, Empty, Head, Load, SeverityBar, total } from '../ui'

export function Reports() {
  const overview = useApi<Overview>('/overview'), policies = useApi<PolicyResult[]>('/policies'), { fail, say } = useApp()
  const file = (name: string, make: () => Promise<[string, string]>) => () => void make().then(([body, type]) => { save(name, body, type); say(`${name} was made in your browser.`) }, fail)
  const data: { name: string; about: string; file: string; make: () => Promise<[string, string]> }[] = [
    { name: 'Findings', about: 'Every finding, resolved ones included', file: 'cloudshield-findings.csv', make: async () => { const { items } = await api<{ items: Finding[] }>('/findings?limit=500'); return [toCsv(['Severity', 'Status', 'Finding', 'Check', 'Resource', 'ID', 'Cloud', 'Region', 'Opened', 'Resolved'], items.map((f) => [f.severity, f.status, f.title, f.policy, f.name, f.uid, f.provider, f.region, f.opened_at, f.resolved_at])), 'text/csv'] } },
    { name: 'Inventory', about: 'Every resource with its tags', file: 'cloudshield-inventory.csv', make: async () => { const { items } = await api<{ items: ResourceRow[] }>('/resources?limit=500'); return [toCsv(['Name', 'Type', 'Cloud', 'Account', 'Region', 'ID', 'Open findings', 'Tags'], items.map((r) => [r.name, typeName(r.type), r.provider, r.account_id, r.region, r.uid, r.open_findings, Object.entries(r.tags).map(([k, v]) => `${k}=${v}`).join('; ')])), 'text/csv'] } },
    { name: 'Attack paths', about: 'Every path with all of its steps', file: 'cloudshield-paths.json', make: async () => [JSON.stringify((await api<{ paths: AttackPath[] }>('/attack-paths')).paths, null, 2), 'application/json'] },
  ]
  return (
    <>
      <Head title="Reports" lead="The state of the last scan, to pass on or to keep." />
      <Load from={overview} rows={8}>{(o) => !o.scan ? <Empty title="No scan yet">A report needs a finished scan.</Empty> : (
        <div className="report">
          <div className="report-page" aria-hidden="true"><p>CloudShield</p><b>Compliance report</b><span>Scan {o.scan.id}, {longDate(o.scan.started_at)}</span><strong>{o.scan.score}</strong><SeverityBar counts={o.open} /><i /><i /><i /><i /><i /></div>
          <div>
            <h2>Compliance report</h2>
            <p>Score {o.scan.score}, {plural(total(o.open), 'open finding')}, {policies.data ? `${policies.data.filter((p) => p.status === 'fail').length} of ${policies.data.length} checks failing` : 'all checks'} and every accepted risk with its reason. From scan {o.scan.id}, {longDate(o.scan.started_at)}.</p>
            <div className="act">{([['pdf', 'PDF, to send'], ['html', 'HTML, to read'], ['csv', 'CSV, to calculate']] as const).map(([kind, text], i) => <a key={kind} className={i ? 'button' : 'button primary'} href={`/api/v1/reports/compliance.${kind}`} download>{text}</a>)}</div>
            <p className="note">The server makes these three, and the audit log records who asked for them. A report is not a certification.</p>
          </div>
        </div>
      )}</Load>
      <Block title="Data" note="Made in your browser. Each file holds up to 500 rows."><ul className="rows">{data.map((d) => <li key={d.name}><span><b>{d.name}</b><small>{d.about}</small></span><button onClick={file(d.file, d.make)}>Download {d.file.split('.').at(-1)!.toUpperCase()}</button></li>)}</ul></Block>
    </>
  )
}
