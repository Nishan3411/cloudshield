import { Ruler, Trend } from '../charts'
import { useApp, useCan } from '../context'
import { Model } from '../iso/model'
import { ago, finding, navigate, openSel, carry, plural, PROVIDERS, resource, SEVERITIES, show, useApi, useCloud, useStored } from '../lib'
import { usePreview } from '../preview'
import type { AttackPath, Drift, Finding, Graph, Overview, PlanInfo } from '../types'
import { Block, Close, Empty, ErrorNote, Gain, Head, Link, Load, Loading, Open, PathScore, Route, SeverityBar, SeverityMark, total } from '../ui'
import { Diff } from '../inspector'

export function OverviewPage() {
  const overview = useApi<Overview>('/overview'), graph = useApi<Graph>('/graph'), paths = useApi<{ paths: AttackPath[] }>('/attack-paths'), open = useApi<{ items: Finding[] }>('/findings?status=open&limit=500'), plan = useApi<PlanInfo>('/plan')
  // Everything arrives together, so nothing on the page moves afterwards.
  const ready = graph.data && paths.data && open.data && plan.data
  return <Load from={overview} rows={12}>{(o) => !o.scan ? <><Head title="Overview" /><Empty title="No scan yet"><Link to="/accounts">Connect an account</Link>, then run a scan.</Empty></> : ready ? <Content o={o} g={graph.data!} paths={paths.data!.paths} open={open.data!.items} plan={plan.data!} /> : graph.error || paths.error || open.error ? <ErrorNote retry={graph.reload}>{graph.error ?? paths.error ?? open.error}</ErrorNote> : <Loading rows={12} />}</Load>
}

function Content({ o, g, paths, open, plan }: { o: Overview; g: Graph; paths: AttackPath[]; open: Finding[]; plan: PlanInfo }) {
  const { summary, score, started_at } = o.scan!, cloud = useCloud(), { plan: chosen, setPlan, say } = useApp()
  const previous = o.drift?.previous?.score ?? null, failed = summary.accounts?.filter((a) => a.status !== 'complete') ?? []
  const best = usePreview(plan.available.length ? [] : null)
  const mine = open.filter((f) => !cloud || f.provider === cloud), of = new Map(g.nodes.map((n) => [n.id, n.attrs.provider]))
  const routes = paths.filter((p) => !cloud || of.get(p.target) === cloud), stores = new Set(routes.map((p) => p.target)).size
  const areas = [...new Set(open.map((f) => f.category))].sort(), count = (list: Finding[]) => Object.fromEntries(SEVERITIES.map((s) => [s, list.filter((f) => f.severity === s).length]))
  const down = previous !== null && score !== null ? score - previous : 0
  return (
    <>
      <Head title="Overview" lead={`${plural(summary.resources ?? 0, 'resource')} in ${o.providers.length === 1 ? 'one cloud' : `${o.providers.length} clouds`}. Last scan ${ago(started_at)}.`} />
      {failed.map((a) => <div className="error-note" key={a.account} role="status"><span><b>{a.name}</b> could not be read completely: {a.errors.slice(0, 2).map((e) => `${e.call} (${e.code})`).join(', ')}{a.error_count > 2 && ` and ${a.error_count - 2} more`}. Checks that need this data are reported as unknown.</span></div>)}
      <FirstTask open={open} plan={plan} routes={paths} />
      <section className="posture">
        <div className="posture-text">
          <h2>Security score</h2>
          <p className="score-value">{score ?? 'n/a'}{Math.abs(down) > 0.04 && <span className={down > 0 ? 'ok' : 'bad'}>{down > 0 ? 'up' : 'down'} {Math.abs(down).toFixed(1)}</span>}</p>
          {score !== null && <Ruler score={score} previous={previous} />}
          <p>{routes.length ? <><b>{plural(routes.length, 'path')}</b> {routes.length === 1 ? 'leads' : 'lead'} from the internet to {plural(stores, 'sensitive store')}{cloud && ` in ${PROVIDERS[cloud]}`}.</> : <>No path from the internet to sensitive data was found{cloud && ` in ${PROVIDERS[cloud]}`}.</>}</p>
          <p className="note">{Math.round((summary.pass_rate ?? 0) * 100)}% of the checks pass, weighted by severity.{summary.worst_path ? ` The worst open path lowers the score by ${(0.3 * summary.worst_path).toFixed(0)}%.` : ''}</p>
        </div>
        <Model g={g} label={`Model of the account: ${g.nodes.length} resources on terraces from the internet down to the data. Red lines are steps an attacker could take.`} match={cloud ? (n) => n.attrs.provider === cloud : undefined} onSelect={(n) => { if (n?.account) openSel(resource(n.account, n.id)); else if (n) navigate(carry(`/graph?root=${encodeURIComponent(n.id)}`)) }} />
      </section>

      <div className="halves">
        <Block title="Fix these first" note={plan.available.length ? 'Worked out by running the scan engine once for every possible fix.' : undefined} action={<Link to="/remediation">Plan fixes</Link>}>
          {!plan.available.length ? <ul className="rows">{o.choke_points.map((c) => <li key={c.src + c.dst + c.kind}><span><b>{c.src_label}</b> <span className="muted">{c.kind}</span> <b>{c.dst_label}</b></span><span className="num">breaks {plural(c.paths, 'path')}</span></li>)}</ul>
            : !best.data ? <Loading rows={7} /> : (
              <ol className="gains">{best.data.next.map((n) => { const on = chosen.includes(n.finding); return <li key={n.finding}><Gain by={n.gain} paths={n.paths} /><span><Open sel={finding(n.finding)}>{n.title}</Open><small>{n.name}</small></span><button onClick={() => { setPlan(on ? chosen.filter((x) => x !== n.finding) : [...chosen, n.finding]); say(on ? 'Taken out of the plan.' : 'Added to the plan. Nothing has changed yet.') }} aria-pressed={on}>{on ? 'Planned' : 'Plan'}</button></li> })}</ol>
            )}
        </Block>
        <Block title="Likeliest ways to sensitive data" action={<Link to="/paths">All attack paths</Link>}>
          {routes.length === 0 ? <Empty title="No path was found">This holds for what CloudShield can read and the steps it knows.</Empty> : <ul className="route-list">{routes.slice(0, 4).map((p) => <li key={p.id}><PathScore path={p} /><Route path={p} compact /></li>)}</ul>}
        </Block>
      </div>

      <div className="halves">
        <Block title={plural(mine.length, 'open finding')} action={<Link to="/findings">All findings</Link>}>
          <div className="big-sevbar"><SeverityBar counts={count(mine)} /></div>
          <ul className="legend">{SEVERITIES.map((s) => <li key={s}><Link to={`/findings?severity=${s}`}><SeverityMark level={s} />{s} <b>{count(mine)[s]}</b></Link></li>)}</ul>
          <table className="plain areas"><thead><tr><th>Area</th><th>Findings</th><th className="num">Total</th></tr></thead><tbody>
            {areas.map((name) => { const c = count(mine.filter((f) => f.category === name)), most = Math.max(...areas.map((a) => open.filter((f) => f.category === a).length)); return <tr key={name}><td><Link to={`/findings?category=${name}`}>{name}</Link></td><td><SeverityBar counts={c} max={most} /></td><td className="num">{total(c)}</td></tr> })}
          </tbody></table>
        </Block>
        <Block title="Score over time" action={<Link to="/history">All changes</Link>} note={o.trend.some((t) => t.demo_timeline) ? 'Hollow points are the invented history of the demo.' : undefined}><Trend points={o.trend} /></Block>
      </div>
      {o.drift && <DriftBlock drift={o.drift} />}
    </>
  )
}

/** Three steps from the worst path to a better score, ticked off by what has really happened. */
function FirstTask({ open, plan, routes }: { open: Finding[]; plan: PlanInfo; routes: AttackPath[] }) {
  const [hidden, setHidden] = useStored('first-task-done', false), { plan: chosen, scan, scanning } = useApp(), analyst = useCan('analyst')
  const target = open.find((f) => f.policy === 'CS-AWS-S3-001' && plan.available.some((a) => a.id === f.id)), fixed = plan.in_place.find((f) => f.policy === 'CS-AWS-S3-001'), done = !!fixed?.scanned
  if (hidden || !analyst || (!target && !fixed)) return null
  const planned = !!fixed || (target ? chosen.includes(target.id) : false)
  const step = done ? 3 : fixed ? 2 : planned ? 1 : 0
  const texts = ['Look at the worst problem', 'Apply the fix to the demo', 'Scan again']
  return (
    <section className="first-task" aria-label="First task">
      <div><h2>{done ? 'The bucket is closed.' : 'Close the open bucket'}</h2><p>{done ? 'You found a path, fixed it and saw the score rise. That is the whole loop.' : `A bucket with customer documents can be read by anyone. It is the shortest of ${routes.length} paths.`}</p></div>
      <ol>{texts.map((t, i) => <li key={t} className={i < step ? 'done' : i === step ? 'now' : ''}>{t}</li>)}</ol>
      {step === 0 && target && <button className="primary" onClick={() => openSel(finding(target.id))}>Look at it</button>}
      {step === 1 && <Link className="button primary" to="/remediation">Open the plan</Link>}
      {step === 2 && <button className="primary" disabled={scanning} onClick={scan}>{scanning ? 'Scanning' : 'Run scan'}</button>}
      <Close onClick={() => setHidden(true)} label={done ? 'Finish' : 'Skip this'} />
    </section>
  )
}

export function DriftBlock({ drift, title }: { drift: Drift; title?: string }) {
  const nothing = !drift.resources.length && !drift.findings.length
  return (
    <Block title={title ?? (drift.previous ? `Changed since scan ${drift.previous.id}` : 'First scan')}>
      {nothing ? <Empty title="Nothing changed between these two scans" /> : (
        <div className="halves flush">
          <div><h3>Configuration</h3>
            {drift.resources.length === 0 && <p className="muted">No resource changed.</p>}
            <ul className="changes">{drift.resources.slice(0, 40).map((r) => <li key={r.uid}><p><Open sel={resource(r.account, r.uid)}>{r.name}</Open> <span className="muted">{r.change}</span></p>{r.fields.slice(0, 6).map((f) => <Diff key={f.path} {...f} />)}</li>)}</ul>
            {drift.resources.length > 40 && <p className="muted">and {drift.resources.length - 40} more</p>}
          </div>
          <div><h3>Findings</h3>
            {drift.findings.length === 0 && <p className="muted">No finding was opened or resolved.</p>}
            <ul className="rows">{drift.findings.slice(0, 60).map((f) => <li key={f.id + f.event}><span><Open sel={finding(f.id)}><SeverityMark level={f.severity} />{f.title}</Open><small>{f.name}</small></span><span className={`event ${f.event}`}>{f.event}</span></li>)}</ul>
            {drift.findings.length > 60 && <p className="muted">and {drift.findings.length - 60} more</p>}
          </div>
        </div>
      )}
    </Block>
  )
}
export { show }
