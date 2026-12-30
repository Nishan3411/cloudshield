import { useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from 'react'
import { query } from '../api'
import { Glyph } from '../iso/glyphs'
import { Model, reachable, type GroupBy, type Lines } from '../iso/model'
import { curve, NODE, place } from '../layout'
import { navigate, carry, openSel, plural, resource, setParams, typeName, useApi, useCloud, useRoute, useSel, useWidth } from '../lib'
import type { Graph, GraphEdge, GraphNode } from '../types'
import { Close, DataTable, Empty, Head, Load, Open, Search, Select, SeverityTag, Switch, type Col } from '../ui'

const clip = (text: string, n = 22) => (text.length > n ? text.slice(0, n - 1) + '…' : text)
const SHAPE: Record<string, number> = { critical: 3, high: 2, medium: 1, low: 0 }
type Look = 'model' | 'plan' | 'list'

export function GraphPage() {
  const { params } = useRoute(), cloud = useCloud(), sel = useSel()
  const root = params.get('root') ?? '', lines = (params.get('lines') ?? 'attack') as Lines, depth = params.get('depth') ?? '2', by = (params.get('group') ?? 'provider') as GroupBy, look = (params.get('look') ?? 'model') as Look, layer = params.get('layer') ?? '', text = params.get('q') ?? ''
  const graph = useApi<Graph>('/graph' + query({ root, provider: root ? '' : cloud, depth: root ? depth : '' }))
  // Things without a page of their own, such as the internet, are selected here. Everything else opens in the inspector.
  const [loose, setLoose] = useState<GraphNode | null>(null), selected = sel?.t === 'r' ? sel.uid : (loose?.id ?? null)
  const pick = (n: GraphNode | null) => { if (n?.account) { setLoose(null); openSel(resource(n.account, n.id)) } else { setLoose(n); if (sel?.t === 'r') openSel(null) } }
  const needle = text.trim().toLowerCase(), match = needle || layer ? (n: GraphNode) => (!needle || `${n.label} ${n.id} ${typeName(n.kind)}`.toLowerCase().includes(needle)) && (!layer || n.layer === layer) : undefined
  return (
    <>
      <Head title="Resource graph" lead="Every relation the last scan found. Red lines are steps an attacker from outside could take.">
        <Switch label="Show as" value={look} onChange={(v) => setParams({ look: v === 'model' ? undefined : v, page: undefined, sort: undefined })} options={[['model', 'Model'], ['plan', 'Plan'], ['list', 'List']]} />
      </Head>
      <div className="filters">
        <Search label="Find" value={text} onChange={(v) => setParams({ q: v })} placeholder="Name or type" />
        {look !== 'list' && <Select label="Lines" value={lines} onChange={(v) => setParams({ lines: v === 'attack' ? undefined : v })} options={[['attack', 'Attack steps'], ['all', 'All relations'], ...(look === 'model' ? [['none', 'None'] as [string, string]] : [])]} />}
        {look === 'model' && <Select label="Group by" value={by} onChange={(v) => setParams({ group: v === 'provider' ? undefined : v })} options={[['provider', 'Cloud'], ['region', 'Region'], ['reach', 'Reachable']]} />}
        <Select label="Layer" value={layer} onChange={(v) => setParams({ layer: v })} options={[['', 'All'], ['network', 'Network'], ['compute', 'Compute'], ['identity', 'Identity'], ['data', 'Data'], ['control', 'Keys and logs']]} />
        {root && <Select label="Steps around it" value={depth} onChange={(v) => setParams({ depth: v })} options={[['1', '1'], ['2', '2'], ['3', '3'], ['4', '4']]} />}
        {root && <button onClick={() => setParams({ root: undefined, depth: undefined })}>Show everything</button>}
      </div>
      <Load from={graph} rows={12}>{(g) => !g.nodes.length ? <Empty title="The graph is empty">Run a scan first.</Empty> : (
        <>
          {g.total > g.nodes.length && !root && !cloud && <p className="callout">{g.nodes.length} of {g.total} resources are drawn, starting with what the internet can reach.</p>}
          {look === 'model' ? <Model g={g} by={by} lines={lines} explore selected={selected} onSelect={pick} match={match} label={`Model with ${g.nodes.length} resources and ${g.edges.length} relations. Arrow keys move between resources.`} />
            : look === 'plan' ? <Drawing key={root + cloud} g={g} match={match} attackOnly={lines === 'attack'} selected={selected} onSelect={pick} />
              : <List g={g} match={match} />}
          {loose && selected === loose.id && <Loose n={loose} g={g} pick={pick} close={() => setLoose(null)} />}
          {look !== 'list' && <p className="map-legend"><span><i className="line attack" />attack step{look === 'plan' && ', thicker is likelier'}</span>{look === 'plan' && <span><i className="line internal" />only for somebody already inside</span>}<span><i className="line" />other relation</span><span>Drag to move. Hold Ctrl or Cmd and scroll to zoom.</span></p>}
        </>
      )}</Load>
    </>
  )
}

function List({ g, match }: { g: Graph; match?: (n: GraphNode) => boolean }) {
  const reach = useMemo(() => reachable(g), [g]), rows = g.nodes.filter((n) => n.id !== 'internet' && (!match || match(n))), count = (n: GraphNode) => g.edges.filter((e) => e.src === n.id || e.dst === n.id).length
  const cols: Col<GraphNode>[] = [
    { key: 'name', name: 'Name', sort: (n) => n.label, cell: (n) => <span className="with-glyph"><Glyph kind={n.kind} /><span>{n.account ? <Open sel={resource(n.account, n.id)}>{n.label}</Open> : <b>{n.label}</b>}<small className="only-sm">{typeName(n.kind)}</small></span></span> },
    { key: 'type', name: 'Type', hide: 'sm', sort: (n) => typeName(n.kind), cell: (n) => typeName(n.kind) }, { key: 'layer', name: 'Layer', hide: 'md', sort: (n) => n.layer, cell: (n) => n.layer },
    { key: 'links', name: 'Relations', num: true, sort: count, cell: count }, { key: 'reach', name: 'From the internet', hide: 'sm', sort: (n) => (reach.has(n.id) ? 0 : 1), text: (n) => (reach.has(n.id) ? 'reachable' : 'not reachable'), cell: (n) => (reach.has(n.id) ? <span className="bad">reachable</span> : <span className="muted">not reachable</span>) },
    { key: 'worst', name: 'Worst finding', hide: 'sm', sort: (n) => (n.worst ? 3 - SHAPE[n.worst]! : 9), text: (n) => n.worst ?? '', cell: (n) => (n.worst ? <SeverityTag level={n.worst} /> : <span className="muted">none</span>) },
  ]
  return rows.length ? <DataTable rows={rows} cols={cols} id={(n) => n.id} sel={(n) => resource(n.account ?? 0, n.id)} file="cloudshield-graph" caption={plural(rows.length, 'resource')} menu={(n) => [{ text: 'Only its surroundings', run: () => navigate(carry(`/graph?root=${encodeURIComponent(n.id)}`)) }]} /> : <Empty title="Nothing matches" />
}

/** The internet, the administrator level and other points that are not resources. */
function Loose({ n, g, pick, close }: { n: GraphNode; g: Graph; pick: (n: GraphNode | null) => void; close: () => void }) {
  const by = new Map(g.nodes.map((x) => [x.id, x])), side = (title: string, edges: GraphEdge[], other: 'src' | 'dst') => edges.length > 0 && <div><h3>{title}</h3><ul className="rows">{edges.slice(0, 12).map((e, i) => <li key={i}><span><button className="row-link" onClick={() => pick(by.get(e[other]) ?? null)}>{by.get(e[other])?.label ?? e[other]}</button><small>{e.kind}{e.attrs.ports ? ` ${String(e.attrs.ports)}` : ''}</small></span>{e.likelihood > 0 && <span className="num bad">{Math.round(e.likelihood * 100)}%</span>}</li>)}</ul></div>
  return <section className="loose" aria-label={`Details of ${n.label}`}><div className="block-head"><h2>{n.label}</h2><Close onClick={close} /></div><div className="halves flush">{side('Reached from', g.edges.filter((e) => e.dst === n.id), 'src')}{side('Leads to', g.edges.filter((e) => e.src === n.id), 'dst')}</div></section>
}

interface View { x: number; y: number; k: number }

/** The flat drawing: one column for each layer, every name readable. */
function Drawing({ g, match, attackOnly, selected, onSelect }: { g: Graph; match?: (n: GraphNode) => boolean; attackOnly: boolean; selected: string | null; onSelect: (n: GraphNode | null) => void }) {
  const [hover, setHover] = useState<string | null>(null)
  const exposed = useMemo(() => reachable(g), [g])
  const { layout, edges, hidden } = useMemo(() => {
    const edges = attackOnly ? g.edges.filter((e) => e.likelihood > 0) : g.edges
    const linked = new Set(edges.flatMap((e) => [e.src, e.dst]))
    const nodes = g.nodes.filter((n) => linked.has(n.id) || n.id === selected)
    return { layout: place(nodes, edges), edges, hidden: g.nodes.length - nodes.length }
  }, [g, attackOnly, selected])
  const [box, width] = useWidth<HTMLDivElement>()
  const [view, setView] = useState<View | null>(null)
  // Starts so that the whole width fits; narrow screens keep readable text and scroll by dragging.
  const fit = useMemo<View>(() => { const k = Math.min(1.1, Math.max(0.55, width / layout.width)); return { x: Math.max(0, (width - layout.width * k) / 2), y: 0, k } }, [width, layout])
  const v = view ?? fit
  const height = Math.min(Math.max(layout.height * fit.k, 320), 860)
  const svg = useRef<SVGSVGElement>(null)
  const drag = useRef<{ x: number; y: number; from: View; moved: boolean } | null>(null)

  const zoom = (factor: number, cx = width / 2, cy = height / 2) => setView((old) => {
    const from = old ?? fit
    const k = Math.min(3, Math.max(0.3, from.k * factor))
    return { k, x: cx - ((cx - from.x) * k) / from.k, y: cy - ((cy - from.y) * k) / from.k }
  })
  const zoomRef = useRef(zoom)
  zoomRef.current = zoom
  useEffect(() => {
    // React attaches wheel handlers as passive, and this one has to stop the page from scrolling.
    const el = svg.current
    const wheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return
      e.preventDefault()
      const r = el!.getBoundingClientRect()
      zoomRef.current(Math.exp(-e.deltaY / 300), e.clientX - r.left, e.clientY - r.top)
    }
    el?.addEventListener('wheel', wheel, { passive: false })
    return () => el?.removeEventListener('wheel', wheel)
  }, [width > 0])

  const pointer = {
    onPointerDown: (e: RPointerEvent<SVGSVGElement>) => { if (e.button === 0) drag.current = { x: e.clientX, y: e.clientY, from: v, moved: false } },
    onPointerMove: (e: RPointerEvent<SVGSVGElement>) => {
      const d = drag.current
      if (!d) return
      const dx = e.clientX - d.x, dy = e.clientY - d.y
      if (!d.moved && Math.hypot(dx, dy) < 4) return
      if (!d.moved) { d.moved = true; e.currentTarget.setPointerCapture(e.pointerId) }
      setView({ ...d.from, x: d.from.x + dx, y: d.from.y + dy })
    },
    onPointerUp: () => { if (drag.current && !drag.current.moved && !hover) onSelect(null); drag.current = null },
    onPointerCancel: () => { drag.current = null },
  }

  const focus = hover ?? selected
  const lit = useMemo(() => {
    if (!focus) return null
    return new Set([focus, ...edges.filter((e) => e.src === focus || e.dst === focus).flatMap((e) => [e.src, e.dst])])
  }, [focus, edges])
  const dim = (id: string) => (lit && layout.placed.has(focus!) ? !lit.has(id) : match ? !match(layout.placed.get(id)!) : false)

  return (
    <>
      <div className="map" ref={box}>
          {width > 0 && (
            <svg ref={svg} width={width} height={height} {...pointer} role="group" aria-label={`Map with ${layout.placed.size} resources and ${edges.length} relations`}>
              <g transform={`translate(${v.x} ${v.y}) scale(${v.k})`}>
                {layout.columns.map((c) => <g key={c.name}><rect x={c.x - 14} y="0" width={NODE.w + 28} height={Math.max(layout.height, height / v.k)} className="zone" /><text x={c.x} y="24" className="zone-name">{c.name}</text></g>)}
                <g fill="none">{edges.map((e, i) => {
                  const a = layout.placed.get(e.src), b = layout.placed.get(e.dst)
                  if (!a || !b) return null
                  const on = focus !== null && (e.src === focus || e.dst === focus)
                  return <path key={i} d={curve(a, b)} className={`edge${e.likelihood > 0 ? (exposed.has(e.src) ? ' attack' : ' attack internal') : ''}${on ? ' on' : focus ? ' off' : ''}`} strokeWidth={e.likelihood > 0 ? 1 + 2 * e.likelihood : 1} />
                })}</g>
                {[...layout.placed.values()].map((n) => (
                  <g key={n.id} transform={`translate(${n.x} ${n.y})`} className={`node ${n.layer}${dim(n.id) ? ' dim' : ''}${selected === n.id ? ' selected' : ''}`}
                    tabIndex={0} role="button" aria-pressed={selected === n.id} aria-label={`${n.label}, ${typeName(n.kind)}${n.worst ? `, worst finding ${n.worst}` : ''}`}
                    onPointerEnter={() => setHover(n.id)} onPointerLeave={() => setHover(null)} onClick={() => { if (!drag.current?.moved) onSelect(n) }}
                    onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(n) } if (e.key === 'Escape' && selected) { e.stopPropagation(); onSelect(null) } }}>
                    <title>{`${n.label}\n${typeName(n.kind)}`}</title>
                    <rect width={NODE.w} height={NODE.h} rx={n.layer === 'data' ? 0 : 4} />
                    <text x="10" y="17">{clip(n.label, n.worst ? 19 : 22)}</text>
                    {n.worst && <Mark level={n.worst} />}
                  </g>
                ))}
              </g>
            </svg>
          )}
          <div className="map-tools"><button onClick={() => zoom(1.25)} aria-label="Zoom in">+</button><button onClick={() => zoom(0.8)} aria-label="Zoom out">−</button><button onClick={() => setView(null)}>Fit</button></div>
      </div>
      {hidden > 0 && <p className="note">{plural(hidden, 'resource')} without {attackOnly ? 'an attack step' : 'relations'} left out.</p>}
    </>
  )
}

function Mark({ level }: { level: string }) {
  const at = `translate(${NODE.w - 18} 7.5)`
  const rank = SHAPE[level]
  if (rank === 3) return <path transform={at} className="mark critical" d="M6 0l6 6-6 6-6-6z" />
  if (rank === 2) return <path transform={at} className="mark high" d="M6 1l6 10H0z" />
  if (rank === 1) return <rect transform={at} className="mark medium" x="1.5" y="1.5" width="9" height="9" />
  return <circle transform={at} className="mark low hollow" cx="6" cy="6" r="4" />
}
