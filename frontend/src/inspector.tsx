import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { api, query } from './api'
import { useApp, useCan } from './context'
import { check, controls, finding, longDate, openSel, parseSel, plural, PROVIDERS, refreshAll, resource, selText, shortDate, show, typeName, useApi, useRoute, useStored, type Sel } from './lib'
import { Glyph } from './iso/glyphs'
import type { FindingDetail, Graph, PolicyDetail, ResourceDetail } from './types'
import { OPERATORS, RuleTree } from './rule'
import { Close, Code, ErrorNote, Field, Link, Load, Open, PathScore, Route, SeverityMark, SeverityTag, Status, Tabs } from './ui'

/** Details of a resource, a finding or a check. It stays open while you move between pages. */
export function Inspector() {
  const { params } = useRoute(), text = params.get('sel'), sel = useMemo(() => parseSel(text), [text])
  const [width, setWidth] = useStored('inspector', 440), [wide, setWide] = useState(() => matchMedia('(min-width: 1180px)').matches)
  const trail = useRef<string[]>([]), [back, setBack] = useState<string>()
  useEffect(() => { const m = matchMedia('(min-width: 1180px)'), on = () => setWide(m.matches); m.addEventListener('change', on); return () => m.removeEventListener('change', on) }, [])
  useEffect(() => {
    const t = trail.current
    if (!text) trail.current = []
    else if (t.at(-2) === text) t.pop()
    else if (t.at(-1) !== text) t.push(text)
    setBack(trail.current.at(-2))
  }, [text])
  const dialog = useRef<HTMLDialogElement>(null), panel = useRef<HTMLElement>(null)
  useEffect(() => { const d = dialog.current; if (sel && !wide && d && !d.open) d.showModal() }, [sel, wide])
  useEffect(() => {
    if (!sel || !wide) return
    const keys = (e: KeyboardEvent) => { if (e.key === 'Escape' && !document.querySelector('dialog[open], .menu-pop')) openSel(null) }
    addEventListener('keydown', keys)
    return () => removeEventListener('keydown', keys)
  }, [sel, wide])
  if (!sel || !text) return null
  const top = <div className="inspector-top">{back ? <button className="quiet" onClick={() => openSel(parseSel(back))}>Back</button> : <span className="muted">{sel.t === 'r' ? 'Resource' : sel.t === 'f' ? 'Finding' : 'Check'}</span>}<Close onClick={() => openSel(null)} label="Close details" /></div>
  const body = <div className="inspector-body" key={text}>{sel.t === 'r' ? <Resource account={sel.account} uid={sel.uid} /> : sel.t === 'f' ? <Finding id={sel.id} /> : <Check id={sel.id} />}</div>
  if (!wide) return <dialog ref={dialog} className="sheet" aria-label="Details" onCancel={(e) => { e.preventDefault(); openSel(null) }} onClick={(e) => { if (e.target === dialog.current) openSel(null) }}>{top}{body}</dialog>
  const clampWidth = (w: number) => Math.round(Math.min(Math.max(w, 340), Math.min(760, innerWidth * 0.5)))
  return (
    <aside ref={panel} className="inspector" style={{ width: clampWidth(width) }} aria-label="Details">
      <div className="grip" role="separator" aria-orientation="vertical" aria-label="Width of the details" tabIndex={0} aria-valuenow={clampWidth(width)} aria-valuemin={340} aria-valuemax={760}
        onKeyDown={(e) => { const d = { ArrowLeft: 24, ArrowRight: -24 }[e.key]; if (d) { e.preventDefault(); setWidth(clampWidth(width + d)) } }}
        onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); e.preventDefault() }} onPointerMove={(e) => { if (e.currentTarget.hasPointerCapture(e.pointerId)) setWidth(clampWidth(innerWidth - e.clientX)) }} />
      {top}{body}
    </aside>
  )
}

const Title = ({ children, kind }: { children: ReactNode; kind?: string }) => <h2 className="inspector-title">{kind && <Glyph kind={kind} size={40} />}<span>{children}</span></h2>
const OUTCOME: Record<string, string> = { pass: 'passes', fail: 'fails', unknown: 'not readable', not_applicable: 'does not apply', suppressed: 'accepted' }
const outcomeClass = (o: string) => (o === 'fail' ? 'bad' : o === 'pass' ? 'ok' : 'muted')

// --- a resource -------------------------------------------------------------------------------------------

type ResourceTab = 'summary' | 'links' | 'config' | 'history' | 'checks'
function Resource({ account, uid }: { account: string; uid: string }) {
  const r = useApi<ResourceDetail>('/resource' + query({ account, uid })), [tab, setTab] = useState<ResourceTab>('summary')
  return <Load from={r} rows={8}>{(r) => {
    const open = r.findings.filter((f) => f.status === 'open')
    return (
      <>
        <Title kind={r.type}>{r.name}</Title>
        <p className="muted">{typeName(r.type)}, {PROVIDERS[r.provider]}, {r.region}</p>
        {r.deleted_scan && <p className="callout">Gone since scan {r.deleted_scan}. This is its last known state.</p>}
        <p className="act"><Link className="button" to={`/graph?root=${encodeURIComponent(r.uid)}`}>Show in the graph</Link></p>
        <Tabs label="About the resource" value={tab} onChange={setTab} tabs={[['summary', 'Summary'], ['links', 'Connections'], ['config', 'Configuration'], ['history', `History ${r.history.length}`], ['checks', `Checks ${r.checks.length}`]]} />
        {tab === 'summary' && <>
          <h3>{open.length ? plural(open.length, 'open finding') : 'No open finding'}</h3>
          {r.findings.length > 0 && <ul className="rows">{r.findings.map((f) => <li key={f.id}><Open sel={finding(f.id)}><SeverityMark level={f.severity} />{f.title}</Open><Status status={f.status === 'suppressed' ? 'accepted' : f.status} /></li>)}</ul>}
          {r.sensitivity && <><h3>Sensitivity</h3><p><b>{Math.round(r.sensitivity.level * 100)}%</b> <span className="muted">{r.sensitivity.reason}</span></p></>}
          {Object.keys(r.tags).length > 0 && <><h3>Tags</h3><dl className="facts-list">{Object.entries(r.tags).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl></>}
          <h3>ID</h3><p><code className="uid">{r.uid}</code></p>
        </>}
        {tab === 'links' && <Connections uid={r.uid} />}
        {tab === 'config' && <><Code label="As read" file={`${r.name}.json`} text={JSON.stringify(r.config, null, 2)} />{Object.keys(r.derived).length > 0 && <Code label="Worked out from it" text={JSON.stringify(r.derived, null, 2)} />}</>}
        {tab === 'history' && <ul className="changes">{r.history.map((h) => (
          <li key={h.scan}><p><b>{h.change}</b> <Link to={`/history?scan=${h.scan}`} className="muted">scan {h.scan}, {longDate(h.at)}</Link></p>{h.fields.map((f) => <Diff key={f.path} {...f} />)}</li>
        ))}</ul>}
        {tab === 'checks' && <ul className="rows">{r.checks.map((c) => <li key={c.policy}><Open sel={check(c.policy)}><SeverityMark level={c.severity} />{c.title}</Open><span className={outcomeClass(c.outcome)}>{OUTCOME[c.outcome]}</span></li>)}</ul>}
      </>
    )
  }}</Load>
}

export const Diff = ({ path, before, after }: { path: string; before?: unknown; after?: unknown }) => <div className="diff"><code>{path}</code><del>{show(before)}</del><ins>{show(after)}</ins></div>

function Connections({ uid }: { uid: string }) {
  const g = useApi<Graph>('/graph' + query({ root: uid, depth: 1 }))
  if (g.error?.includes('not in the graph')) return <p className="muted">This kind of resource has no relations in the graph.</p>
  return <Load from={g} rows={5}>{(g) => {
    const by = new Map(g.nodes.map((n) => [n.id, n]))
    const side = (title: string, edges: Graph['edges'], other: 'src' | 'dst') => edges.length > 0 && <><h3>{title}</h3><ul className="rows">{edges.map((e, i) => { const n = by.get(e[other]); return (
      <li key={i}><span className="with-glyph">{n && <Glyph kind={n.kind} />}<span>{n?.account ? <Open sel={resource(n.account, n.id)}>{n.label}</Open> : <b>{n?.label ?? e[other]}</b>}<small>{e.kind}{e.attrs.ports ? ` ${String(e.attrs.ports)}` : ''}{e.attrs.title ? `: ${String(e.attrs.title)}` : ''}</small></span></span>{e.likelihood > 0 && <span className="num bad" title="How likely this step is for an attacker">{Math.round(e.likelihood * 100)}%</span>}</li>
    ) })}</ul></>
    const into = g.edges.filter((e) => e.dst === uid), from = g.edges.filter((e) => e.src === uid)
    return into.length + from.length ? <>{side('Reached from', into, 'src')}{side('Leads to', from, 'dst')}<p className="note">Percentages are the judged likelihood of a step for an attacker, not a measurement.</p></> : <p className="muted">Nothing is connected to it.</p>
  }}</Load>
}

// --- a finding --------------------------------------------------------------------------------------------

/** "gte 7" in the policy language becomes "at least 7". */
function expectation(rule: string) {
  const [operator = '', ...rest] = rule.split(' '), value = rest.join(' ').replace(/^(True|False|None)$/, (word) => (word === 'None' ? 'none' : word.toLowerCase()))
  if (operator === 'empty') return value === 'true' ? 'empty' : 'not empty'
  return `${OPERATORS[operator] ?? operator} ${value}`.trim()
}

function Finding({ id }: { id: string }) {
  const f = useApi<FindingDetail>(`/findings/${encodeURIComponent(id)}`)
  return <Load from={f} rows={9}>{(f) => <FindingBody f={f} />}</Load>
}

function FindingBody({ f }: { f: FindingDetail }) {
  const { plan, setPlan, say } = useApp(), analyst = useCan('analyst'), [accepting, setAccepting] = useState(false)
  const p = f.policy_detail, planned = plan.includes(f.id), active = f.status !== 'resolved'
  return (
    <>
      <Title>{f.title}</Title>
      <p className="facts"><SeverityTag level={f.severity} /><Status status={f.status === 'suppressed' ? 'accepted' : f.status} /><Open sel={check(f.policy)}>{f.policy}</Open>{controls(p?.frameworks) && <span>{controls(p?.frameworks)}</span>}</p>
      <p className="with-glyph"><Glyph kind={f.type} size={34} /><span><Open sel={resource(f.account, f.uid)}>{f.name}</Open><small>{typeName(f.type)}, {f.region}, account {f.account_id}</small></span></p>
      {f.exception && <p className="callout">Accepted until {shortDate(f.exception.expires_at)} by {f.exception.created_by}: {f.exception.reason}</p>}
      {active && <div className="act">
        {f.can_simulate_fix && <button className={planned ? '' : 'primary'} onClick={() => { setPlan(planned ? plan.filter((x) => x !== f.id) : [...plan, f.id]); say(planned ? 'Taken out of the plan.' : 'Added to the plan. Nothing has changed yet.') }}>{planned ? 'Remove from the plan' : 'Add to the plan'}</button>}
        {planned && <Link className="button primary" to="/remediation">Open the plan</Link>}
        {analyst && f.status === 'open' && !accepting && <button onClick={() => setAccepting(true)}>Accept this risk</button>}
      </div>}
      {accepting && <Accept f={f} close={() => setAccepting(false)} />}
      <h3>Why it matters</h3><p>{p?.rationale}</p>
      <h3>{f.status === 'resolved' ? 'What the last failing scan saw' : 'What the scan saw'}</h3>
      <table className="plain"><thead><tr><th>Setting</th><th>Value</th><th>Expected</th></tr></thead><tbody>{f.evidence.map((e, i) => <tr key={i}><td><code>{e.path}</code></td><td><code className="bad">{show(e.actual)}</code></td><td><code>{expectation(e.expected.replace(e.path, '').trim())}</code></td></tr>)}</tbody></table>
      {f.attack_paths.length > 0 && <><h3>{plural(f.attack_paths.length, 'path')} through this resource</h3><ul className="route-list">{f.attack_paths.slice(0, 3).map((a) => <li key={a.id}><PathScore path={a} /><Route path={a} compact /></li>)}</ul></>}
      {p && <>
        <h3>How to fix it</h3><p>{p.remediation.summary}</p>
        <p className="note">CloudShield only shows these commands and never runs them. Replace the names in capitals.</p>
        {p.remediation.cli && <Code label="Command line" text={p.remediation.cli} />}
        {p.remediation.terraform && <Code label="Terraform" text={p.remediation.terraform} />}
      </>}
      <h3>History</h3>
      <ul className="rows">{f.events.map((e, i) => <li key={i}><span><span className={`event ${e.event}`}>{e.event}</span> {e.reason}</span><Link to={`/history?scan=${e.scan}`}>scan {e.scan}, {shortDate(e.at)}</Link></li>)}</ul>
    </>
  )
}

function Accept({ f, close }: { f: FindingDetail; close: () => void }) {
  const [error, setError] = useState<string>(), { say } = useApp()
  return (
    <form className="inline-form boxed" onSubmit={async (e: FormEvent<HTMLFormElement>) => {
      e.preventDefault()
      const form = new FormData(e.currentTarget)
      try {
        const { id } = await api<{ id: number }>('/exceptions', { body: { policy: f.policy, resource_pattern: f.uid, reason: form.get('reason'), days: Number(form.get('days')) } })
        close(); refreshAll()
        say(`Accepted for ${String(form.get('days'))} days.`, async () => { await api(`/exceptions/${id}`, { method: 'DELETE' }); refreshAll() })
      } catch (problem) { setError((problem as Error).message) }
    }}>
      <Field label="Reason" hint="At least 10 characters. It appears in the compliance report.">{(p) => <textarea {...p} name="reason" minLength={10} maxLength={500} required rows={2} autoFocus />}</Field>
      <Field label="Valid for (days)">{(p) => <input {...p} name="days" type="number" min={1} max={365} defaultValue={30} required />}</Field>
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="act"><button className="primary">Accept until then</button><button type="button" onClick={close}>Cancel</button></div>
    </form>
  )
}

// --- a check ----------------------------------------------------------------------------------------------

function Check({ id }: { id: string }) {
  const c = useApi<PolicyDetail>(`/policies/${encodeURIComponent(id)}`)
  return <Load from={c} rows={9}>{(c) => (
    <>
      <Title kind={c.resource}>{c.title}</Title>
      <p className="facts"><SeverityTag level={c.severity} /><span>{c.id}</span><span>{controls(c.frameworks) || 'not mapped to a CIS control'}</span></p>
      <p>{c.rationale}</p>
      <h3>{plural(c.resources.length, 'resource')} of this type</h3>
      {c.resources.length === 0 ? <p className="muted">There is no {typeName(c.resource)} in the inventory.</p> : <ul className="rows">{c.resources.map((r) => <li key={r.account + r.uid}><Open sel={r.finding ? finding(r.finding) : resource(r.account, r.uid)}>{r.name}</Open><span className={outcomeClass(r.outcome)}>{OUTCOME[r.outcome]}</span></li>)}</ul>}
      <h3>The rule</h3>
      {c.when && <><p className="note">Applies only when</p><RuleTree rule={c.when} /><p className="note">and then passes when</p></>}
      {!c.when && <p className="note">A resource passes when</p>}
      <RuleTree rule={c.check} />
      <h3>How to fix it</h3><p>{c.remediation.summary}</p>
      {c.remediation.cli && <Code label="Command line" text={c.remediation.cli} />}
      {c.remediation.terraform && <Code label="Terraform" text={c.remediation.terraform} />}
      <h3>Examples in the policy file</h3>
      <p className="note">Both scan engines are tested with these two.</p>
      <Code label="Passes" text={JSON.stringify(c.examples.pass, null, 2)} /><Code label="Fails" text={JSON.stringify(c.examples.fail, null, 2)} />
    </>
  )}</Load>
}
export { selText, type Sel }
