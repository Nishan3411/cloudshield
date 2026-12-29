import { Fragment, useState } from 'react'
import { controls, plural, PROVIDERS, setParams, typeName, useApi, useRoute } from '../lib'
import type { PolicyResult } from '../types'
import { Code, Empty, Link, Load, PageHead, Search, Select, SeverityTag } from '../ui'

const RESULT: Record<PolicyResult['status'], string> = { fail: 'Failing', accepted: 'Accepted risk', unknown: 'Not readable', pass: 'Passing', no_resources: 'No resources' }

export function Compliance() {
  const policies = useApi<PolicyResult[]>('/policies')
  const { params } = useRoute()
  const [text, setText] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const provider = params.get('provider') ?? '', result = params.get('result') ?? ''
  return (
    <>
      <PageHead title="Compliance" lead="Every check, named after the problem it looks for, with its result in the last scan and the CIS control where the match is certain.">
        {(['html', 'pdf', 'csv'] as const).map((kind) => <a key={kind} className="button" href={`/api/v1/reports/compliance.${kind}`} download>Report as {kind.toUpperCase()}</a>)}
      </PageHead>
      <div className="filters">
        <Search label="Search" value={text} onChange={setText} placeholder="Title, ID or CIS number" />
        <Select label="Cloud" value={provider} onChange={(v) => setParams({ provider: v })} options={[['', 'All'], ...Object.entries(PROVIDERS)]} />
        <Select label="Result" value={result} onChange={(v) => setParams({ result: v })} options={[['', 'All'], ...Object.entries(RESULT)]} />
      </div>
      <Load from={policies} rows={12}>{(all) => {
        const needle = text.trim().toLowerCase()
        const shown = all.filter((p) => (!provider || p.provider === provider) && (!result || p.status === result) && (!needle || `${p.id} ${p.title} ${controls(p.frameworks)}`.toLowerCase().includes(needle)))
        if (!shown.length) return <Empty title="No check matches these filters" />
        return (
          <div className="scroll"><table>
            <caption>{plural(shown.length, 'check')}, {shown.filter((p) => p.status === 'fail').length} failing</caption>
            <thead><tr><th>Check</th><th>Severity</th><th>CIS reference</th><th className="num">Pass</th><th className="num">Fail</th><th className="num">Accepted</th><th className="num">Unknown</th><th>Result</th></tr></thead>
            <tbody>{shown.map((p) => (
              <Fragment key={p.id}>
                <tr>
                  <td><button className="row-link" aria-expanded={open === p.id} onClick={() => setOpen(open === p.id ? null : p.id)}>{p.title}</button><br /><small>{p.id}, {typeName(p.resource)}</small></td>
                  <td><SeverityTag level={p.severity} /></td><td>{controls(p.frameworks) || <span className="muted">not mapped</span>}</td>
                  <td className="num">{p.passed}</td><td className="num">{p.failed ? <Link to={`/findings?status=open&policy=${p.id}`}>{p.failed}</Link> : 0}</td><td className="num">{p.suppressed}</td><td className="num">{p.unknown}</td>
                  <td><span className={`result ${p.status}`}>{RESULT[p.status]}</span></td>
                </tr>
                {open === p.id && <tr className="expanded"><td colSpan={8}><p>{p.rationale}</p><p><b>Fix:</b> {p.remediation.summary}</p>{p.remediation.cli && <Code label="Command line" text={p.remediation.cli} />}{p.remediation.terraform && <Code label="Terraform" text={p.remediation.terraform} />}</td></tr>}
              </Fragment>
            ))}</tbody>
          </table></div>
        )
      }}</Load>
      <p className="note">Control numbers are for orientation. This is not a certification, and CloudShield is not affiliated with the Center for Internet Security.</p>
    </>
  )
}
