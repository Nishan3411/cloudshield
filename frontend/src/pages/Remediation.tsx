import { useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { Ruler } from '../charts'
import { useApp, useCan } from '../context'
import { Model } from '../iso/model'
import { finding, longDate, openSel, plural, refreshAll, resource, save, setParams, useApi, useCloud, useRoute } from '../lib'
import { usePreview } from '../preview'
import type { Finding, FindingDetail, Graph, PlanInfo, PolicyResult, Preview } from '../types'
import { Block, Code, Confirm, Empty, ErrorNote, Gain, Head, Load, Loading, Open, PathScore, Route, Search, SeverityMark, Switch } from '../ui'

export function Remediation() {
  const info = useApi<PlanInfo>('/plan'), graph = useApi<Graph>('/graph')
  return (
    <Load from={info} rows={12}>{(info) => !info.available.length && !info.in_place.length
      ? <><Head title="Remediation" /><Empty title="Nothing to plan">A preview needs the demo data. In a real account, open a finding to see how to fix it, change it yourself and scan again.</Empty></>
      : graph.data ? <Workspace info={info} g={graph.data} /> : graph.error ? <ErrorNote retry={graph.reload}>{graph.error}</ErrorNote> : <Loading rows={12} />}</Load>
  )
}

const order = { critical: 0, high: 1, medium: 2, low: 3 }

function Workspace({ info, g }: { info: PlanInfo; g: Graph }) {
  const { plan, setPlan, say, fail, scan, scanning } = useApp(), analyst = useCan('analyst'), cloud = useCloud(), { params } = useRoute()
  const known = useMemo(() => new Map(info.available.map((f) => [f.id, f])), [info]), chosen = plan.filter((id) => known.has(id))
  // Findings that were fixed or accepted elsewhere drop out of the plan.
  useEffect(() => { if (chosen.length !== plan.length) setPlan(chosen) })
  const preview = usePreview(chosen), p = preview.data, waiting = info.in_place.filter((f) => !f.scanned)
  const [text, setText] = useState(''), [asking, setAsking] = useState(false), [busy, setBusy] = useState(false), view = params.get('view') === 'runbook' ? 'runbook' : 'effect'
  const shown = info.available.filter((f) => (!cloud || f.provider === cloud) && `${f.title} ${f.name} ${f.policy}`.toLowerCase().includes(text.toLowerCase())).sort((a, b) => order[a.severity] - order[b.severity] || a.title.localeCompare(b.title))
  const toggle = (id: string) => setPlan(chosen.includes(id) ? chosen.filter((x) => x !== id) : [...chosen, id])
  const apply = async () => {
    setBusy(true)
    try {
      await api('/plan/apply', { body: { findings: chosen } })
      const ids = [...chosen]; setPlan([]); refreshAll()
      say(`${plural(ids.length, 'fix', 'fixes')} applied to the demo. Run a scan to confirm.`, async () => { for (const id of ids) await api(`/findings/${id}/simulate-fix`, { method: 'DELETE' }); setPlan(ids); refreshAll() })
    } catch (e) { fail(e) }
    setBusy(false)
  }
  const undo = async (ids: string[]) => { try { for (const id of ids) await api(`/findings/${id}/simulate-fix`, { method: 'DELETE' }); refreshAll(); say('Undone. Run a scan to see the original findings again.') } catch (e) { fail(e) } }
  return (
    <>
      <Head title="Remediation" lead="Choose fixes and see what the next scan would find. The scan engine works it out in memory, and nothing changes until you apply the plan.">
        <Switch label="Show" value={view} onChange={(v) => setParams({ view: v === 'effect' ? undefined : v })} options={[['effect', 'Effect'], ['runbook', 'Runbook']]} />
      </Head>
      {waiting.length > 0 && <p className="callout" role="status"><span>{plural(waiting.length, 'simulated fix is', 'simulated fixes are')} in place but not scanned yet.</span>{analyst && <button className="primary" onClick={scan} disabled={scanning}>{scanning ? 'Scanning' : 'Run scan'}</button>}</p>}
      <div className="workspace">
        <section className="chooser" aria-label="Fixes to choose from">
          <Search label="Find a fix" value={text} onChange={setText} placeholder="Problem, resource or check" />
          <p className="note">{chosen.length ? <>{chosen.length} chosen. <button className="row-link" onClick={() => setPlan([])}>Clear</button></> : `${info.available.length} findings have a simulated fix.`}</p>
          <ul>{shown.map((f) => <li key={f.id} className={chosen.includes(f.id) ? 'on' : ''}><label><input type="checkbox" checked={chosen.includes(f.id)} onChange={() => toggle(f.id)} /><span><SeverityMark level={f.severity} /> {f.title}<small>{f.name}</small></span></label><button className="quiet" aria-label={`Details of ${f.title}, ${f.name}`} onClick={() => openSel(finding(f.id))}>Details</button></li>)}</ul>
          {!shown.length && <p className="muted">No fix matches.</p>}
        </section>
        <div className={preview.loading ? 'outcome stale' : 'outcome'}>
          {preview.error && <ErrorNote>{preview.error}</ErrorNote>}
          {!p ? <Loading rows={10} /> : view === 'effect' ? <Effect p={p} g={g} chosen={chosen.length} add={(id) => setPlan([...chosen, id])} /> : <Runbook list={chosen.map((id) => known.get(id)!)} p={p} />}
          {p && chosen.length > 0 && <div className="act"><button className="primary" disabled={!analyst || busy} title={analyst ? undefined : 'Your role can preview but not apply'} onClick={() => setAsking(true)}>Apply {plural(chosen.length, 'fix', 'fixes')} to the demo</button></div>}
        </div>
      </div>
      {info.in_place.length > 0 && (
        <Block title="Simulated fixes in place" action={analyst && <button onClick={() => undo(info.in_place.map((f) => f.finding))}>Undo all</button>}>
          <ul className="rows">{info.in_place.map((f) => <li key={f.finding}><span><Open sel={finding(f.finding)}>{f.title}</Open><small>{f.name}, applied {longDate(f.at)}</small></span><span>{f.scanned ? <span className="ok">confirmed by a scan</span> : <span className="muted">not scanned yet</span>}{analyst && <button className="quiet" onClick={() => undo([f.finding])}>Undo</button>}</span></li>)}</ul>
        </Block>
      )}
      {asking && <Confirm title={`Apply ${plural(chosen.length, 'fix', 'fixes')}?`} yes="Apply to the demo" onYes={apply} onClose={() => setAsking(false)}><p>This changes the invented inventory of Halden Freight and nothing else. CloudShield has no way to change a real account. You can undo it.</p></Confirm>}
    </>
  )
}

function Effect({ p, g, chosen, add }: { p: Preview; g: Graph; chosen: number; add: (id: string) => void }) {
  const gain = (p.after.score ?? 0) - (p.before.score ?? 0)
  return (
    <>
      <div className="before-after">
        <div><h2>{chosen ? 'Score after the plan' : 'Score now'}</h2><p className="score-value small">{p.after.score}{gain > 0.04 && <span className="ok">up {gain.toFixed(1)}</span>}</p><Ruler score={p.after.score ?? 0} previous={chosen ? p.before.score : null} /></div>
        <dl className="numbers">
          {([['Open findings', p.before.findings, p.after.findings], ['Attack paths', p.before.attack_paths, p.after.attack_paths], ['Worst path', p.before.worst_path, p.after.worst_path]] as const).map(([name, a, b]) => <div key={name}><dt>{name}</dt><dd>{a !== b && <><del>{a}</del> <span className="sr-only">becomes</span></>}<b>{b}</b></dd></div>)}
        </dl>
      </div>
      <Model g={g} routes={p.paths_left} cut={p.paths_broken} onSelect={(n) => { if (n?.account) openSel(resource(n.account, n.id)) }} label={`${plural(p.paths_left.length, 'path')} would stay open and ${p.paths_broken.length} would be closed`}>
        <p className="model-key"><span><i className="line attack" />stays open</span><span><i className="line gone" />closed by the plan</span></p>
      </Model>
      {p.next.length > 0 && <Block title={chosen ? 'Next best fix' : 'Where to start'}><ol className="gains">{p.next.slice(0, 3).map((n) => <li key={n.finding}><Gain by={n.gain} paths={n.paths} /><span><Open sel={finding(n.finding)}>{n.title}</Open><small>{n.name}</small></span><button onClick={() => add(n.finding)}>Add</button></li>)}</ol></Block>}
      {p.paths_broken.length > 0 && <Block title={`${plural(p.paths_broken.length, 'path')} closed`}><ul className="route-list">{p.paths_broken.map((a) => <li key={a.id}><PathScore path={a} was /><Route path={a} compact cut /></li>)}</ul></Block>}
      {p.resolved.length > chosen && chosen > 0 && <p className="note">The plan also settles {p.resolved.length - chosen} other {p.resolved.length - chosen === 1 ? 'finding' : 'findings'} on the same resources.</p>}
    </>
  )
}

/** The chosen fixes as one document somebody can work through in the real console. */
function Runbook({ list, p }: { list: Finding[]; p: Preview }) {
  const policies = useApi<PolicyResult[]>('/policies'), by = new Map((policies.data ?? []).map((x) => [x.id, x]))
  if (!list.length) return <Empty title="The runbook is empty">Choose fixes on the left. Their commands are collected here in one document.</Empty>
  const text = [`# Remediation plan`, '', `${plural(list.length, 'fix', 'fixes')}. Expected score ${p.before.score} to ${p.after.score}, attack paths ${p.before.attack_paths} to ${p.after.attack_paths}.`, 'CloudShield does not run these commands. Replace the names in capitals.', ...list.flatMap((f, i) => { const r = by.get(f.policy)?.remediation; return ['', `## ${i + 1}. ${f.title}`, '', `Resource: ${f.uid}`, `Severity: ${f.severity}, check ${f.policy}`, '', r?.summary ?? '', ...(r?.cli ? ['', '```sh', r.cli.trimEnd(), '```'] : []), ...(r?.terraform ? ['', '```hcl', r.terraform.trimEnd(), '```'] : [])] })].join('\n')
  return (
    <Block title="Runbook" note="CloudShield only collects these steps. You run them, then a scan confirms the result." action={<button onClick={() => save('remediation-plan.md', text, 'text/markdown')}>Download</button>}>
      <ol className="runbook">{list.map((f) => { const r = by.get(f.policy)?.remediation; return <li key={f.id}><h3><Open sel={finding(f.id)}>{f.title}</Open></h3><p><b>{f.name}</b> <code className="uid">{f.uid}</code></p><p>{r?.summary}</p>{r?.cli && <Code label="Command line" text={r.cli} />}{r?.terraform && <Code label="Terraform" text={r.terraform} />}</li> })}</ol>
    </Block>
  )
}
export type { FindingDetail }
