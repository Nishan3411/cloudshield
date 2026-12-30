import { Trend } from '../charts'
import { Model } from '../iso/model'
import { longDate, openSel, plural, resource, setParams, shortDate, useApi, useRoute } from '../lib'
import type { Drift, Graph, Scan } from '../types'
import { Empty, Head, Load, total } from '../ui'
import { DriftBlock } from './Overview'

export function Changes() {
  const scans = useApi<{ items: Scan[] }>('/scans?limit=60')
  return (
    <>
      <Head title="Changes" lead="What was different in each scan, and what that did to the score." />
      <Load from={scans} rows={12}>{({ items }) => { const done = items.filter((s) => s.score !== null); return done.length ? <Content all={items} done={done} /> : <Empty title="No scan yet">Run a scan first.</Empty> }}</Load>
    </>
  )
}

function Content({ all, done }: { all: Scan[]; done: Scan[] }) {
  const { params } = useRoute(), chosen = done.find((s) => String(s.id) === params.get('scan')) ?? done[0]!, before = done[done.indexOf(chosen) + 1]
  const drift = useApi<Drift>(`/scans/${chosen.id}/drift`), graph = useApi<Graph>(`/graph?scan=${chosen.id}`)
  const pick = (id: number) => setParams({ scan: id === done[0]!.id ? undefined : String(id) }), change = before && chosen.score !== null && before.score !== null ? chosen.score - before.score : 0
  const changed = new Set(drift.data?.resources.map((r) => r.uid) ?? [])
  return (
    <>
      <Trend points={[...done].reverse().map((s) => ({ scan: s.id, at: s.started_at, score: s.score, demo_timeline: s.demo_timeline, open: s.open ?? {} }))} picked={chosen.id} onPick={pick} />
      <div className="timeline-page">
        <ol className="scans" aria-label="Scans">{all.map((s) => { const i = done.indexOf(s), d = i >= 0 && done[i + 1]?.score != null && s.score !== null ? s.score - done[i + 1]!.score! : 0; return (
          <li key={s.id}><button aria-pressed={s === chosen} disabled={s.score === null} onClick={() => pick(s.id)}><span><b>Scan {s.id}</b><small>{longDate(s.started_at)}</small><small>{s.demo_timeline ? 'invented history' : `started by ${s.started_by}`}</small></span><span className="num">{s.score ?? s.status}{Math.abs(d) > 0.04 && <small className={d > 0 ? 'ok' : 'bad'}>{d > 0 ? '+' : '−'}{Math.abs(d).toFixed(1)}</small>}</span></button></li>
        ) })}</ol>
        <div className="scan-detail">
          <h2>Scan {chosen.id}, {shortDate(chosen.started_at)}</h2>
          <p>{plural(chosen.resources ?? 0, 'resource')}, {plural(total(chosen.open ?? {}), 'open finding')}, {plural(chosen.attack_paths ?? 0, 'attack path')}. {before && (Math.abs(change) < 0.05 ? 'The score did not move.' : <>The score went {change > 0 ? 'up' : 'down'} by <b className={change > 0 ? 'ok' : 'bad'}>{Math.abs(change).toFixed(1)}</b>.</>)}</p>
          {graph.data ? <Model g={graph.data} changed={changed} match={changed.size ? (n) => changed.has(n.id) : undefined} lines="attack" onSelect={(n) => { if (n?.account) openSel(resource(n.account, n.id)) }} label={`The model as scan ${chosen.id} saw it. ${plural(changed.size, 'changed resource')} stand out.`} /> : graph.error ? <p className="note">{graph.error}</p> : <div className="model-wait" />}
          <Load from={drift} rows={6}>{(d) => <DriftBlock drift={d} title={d.previous ? `Different from scan ${d.previous.id}` : 'The first scan'} />}</Load>
        </div>
      </div>
    </>
  )
}
