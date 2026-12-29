import { Ruler, Trend } from '../charts'
import { ago, plural, SEVERITIES, show, useApi } from '../lib'
import type { Drift, Overview } from '../types'
import { Empty, Link, Load, PageHead, Panel, Route, SeverityBar, SeverityMark } from '../ui'

export function OverviewPage() {
  const overview = useApi<Overview>('/overview')
  return <Load from={overview} rows={12}>{(o) => (o.scan ? <Content o={o} /> : <><PageHead title="Overview" /><Empty title="No scan yet">Connect an account under Settings, then run a scan.</Empty></>)}</Load>
}

function Content({ o }: { o: Overview }) {
  const { summary, score, started_at } = o.scan!
  const previous = o.drift?.previous?.score ?? null
  const open = SEVERITIES.reduce((n, s) => n + (o.open[s] ?? 0), 0)
  const failed = summary.accounts?.filter((a) => a.status !== 'complete') ?? []
  return (
    <>
      <PageHead title="Overview" lead={`${plural(summary.resources ?? 0, 'resource')} in ${o.providers.length === 1 ? 'one cloud' : `${o.providers.length} clouds`}. Last scan ${ago(started_at)}.`} />
      {failed.map((a) => <div className="error-note" key={a.account} role="status"><span><b>{a.name}</b> could not be read completely: {a.errors.slice(0, 2).map((e) => `${e.call} (${e.code})`).join(', ')}{a.error_count > 2 && ` and ${a.error_count - 2} more`}. Checks that need this data are reported as unknown.</span></div>)}
      <div className="grid-2 lead-row">
        <section className="score">
          <h2>Security score</h2>
          <p className="score-value">{score ?? 'n/a'}{previous !== null && score !== null && previous !== score && <span className={score > previous ? 'up' : 'down'}>{score > previous ? 'up' : 'down'} {Math.abs(score - previous).toFixed(1)} since scan {o.drift!.previous!.id}</span>}</p>
          {score !== null && <Ruler score={score} previous={previous} />}
          <p className="note">{Math.round((summary.pass_rate ?? 0) * 100)}% of checks pass, weighted by severity. {summary.worst_path ? `An open attack path scored ${summary.worst_path} lowers the result by ${(0.3 * summary.worst_path).toFixed(0)}%.` : 'No attack path is open.'}</p>
        </section>
        <Panel title="Score over time" note={o.trend.some((t) => t.demo_timeline) ? 'Hollow points are the invented history of the demo.' : undefined}><Trend points={o.trend} /></Panel>
      </div>

      <Panel title="Likeliest ways to sensitive data" action={<Link to="/paths">All attack paths</Link>}>
        {o.attack_paths.length === 0 ? <Empty title="No path from the internet to sensitive data was found" /> : (
          <ul className="route-list">{o.attack_paths.map((p) => <li key={p.id}><span className={`path-score ${p.level}`}><b>{p.score}</b>{p.level}</span><Route path={p} compact /></li>)}</ul>
        )}
      </Panel>

      <div className="grid-2">
        <Panel title={plural(open, 'open finding')} action={<Link to="/findings?status=open">All findings</Link>}>
          <div className="big-sevbar"><SeverityBar counts={o.open} /></div>
          <ul className="legend">{SEVERITIES.map((s) => <li key={s}><Link to={`/findings?status=open&severity=${s}`}><SeverityMark level={s} />{s} <b>{o.open[s] ?? 0}</b></Link></li>)}</ul>
          <table className="plain"><thead><tr><th>Area</th><th className="wide-cell">Findings</th><th className="num">Total</th></tr></thead><tbody>
            {Object.entries(o.categories).map(([name, counts]) => (
              <tr key={name}><td><Link to={`/findings?status=open&category=${name}`}>{name}</Link></td><td><SeverityBar counts={counts} /></td><td className="num">{SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0)}</td></tr>
            ))}
          </tbody></table>
        </Panel>
        <Panel title="Fix these first" note="Closing one of these steps breaks the most attack paths.">
          <ul className="rows">{o.choke_points.map((c) => <li key={c.src + c.dst + c.kind}><span><b>{c.src_label}</b> <span className="muted">{c.kind}</span> <b>{c.dst_label}</b></span><span className="num">{plural(c.paths, 'path')}</span></li>)}</ul>
          <h3>Most urgent findings</h3>
          <ul className="rows">{o.top_findings.map((f) => <li key={f.id}><Link to={`/findings?id=${f.id}`}><SeverityMark level={f.severity} />{f.title}</Link><code>{f.name}</code></li>)}</ul>
        </Panel>
      </div>
      {o.drift && <DriftPanel drift={o.drift} />}
    </>
  )
}

export function DriftPanel({ drift }: { drift: Drift }) {
  const nothing = !drift.resources.length && !drift.findings.length
  return (
    <Panel title={drift.previous ? `Changed since scan ${drift.previous.id}` : 'First scan'}>
      {nothing ? <Empty title="Nothing changed between the last two scans" /> : (
        <div className="grid-2 flush">
          <div><h3>Configuration</h3>
            {drift.resources.length === 0 && <p className="muted">No resource changed.</p>}
            <ul className="changes">{drift.resources.slice(0, 12).map((r) => (
              <li key={r.uid}><Link to={`/inventory?account=${r.account}&uid=${encodeURIComponent(r.uid)}`}>{r.name}</Link> <span className="muted">{r.change}</span>
                {r.fields.slice(0, 4).map((f) => <div key={f.path} className="diff"><code>{f.path}</code><del>{show(f.before)}</del><ins>{show(f.after)}</ins></div>)}
              </li>
            ))}</ul>
            {drift.resources.length > 12 && <p className="muted">and {drift.resources.length - 12} more</p>}
          </div>
          <div><h3>Findings</h3>
            {drift.findings.length === 0 && <p className="muted">No finding was opened or resolved.</p>}
            <ul className="rows">{drift.findings.slice(0, 12).map((f) => <li key={f.id}><Link to={`/findings?id=${f.id}`}><SeverityMark level={f.severity} />{f.title}</Link><span className={`event ${f.event}`}>{f.event}</span></li>)}</ul>
            {drift.findings.length > 12 && <p className="muted">and {drift.findings.length - 12} more</p>}
          </div>
        </div>
      )}
    </Panel>
  )
}
