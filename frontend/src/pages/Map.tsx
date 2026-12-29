import { useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from 'react'
import { query } from '../api'
import { curve, NODE, place, type Placed } from '../layout'
import { plural, PROVIDERS, setParams, typeName, useApi, useRoute, useWidth } from '../lib'
import type { Graph, GraphEdge } from '../types'
import { Empty, Link, Load, PageHead, Search, Select, SeverityTag } from '../ui'

const clip = (text: string, n = 22) => (text.length > n ? text.slice(0, n - 1) + '…' : text)
const SHAPE: Record<string, number> = { critical: 3, high: 2, medium: 1, low: 0 }

export function ArchitectureMap() {
  const { params } = useRoute()
  const root = params.get('root') ?? '', provider = params.get('provider') ?? '', show = params.get('show') ?? 'all', depth = params.get('depth') ?? '2'
  const [text, setText] = useState('')
  const graph = useApi<Graph>('/graph' + query({ root, provider: root ? '' : provider, depth: root ? depth : '' }))
  return (
    <>
      <PageHead title="Architecture map" lead="Every relation the last scan found, from the internet on the left to data on the right. Red lines are steps an attacker from outside could take." />
      <div className="filters">
        <Search label="Find a resource" value={text} onChange={setText} placeholder="Name" />
        <Select label="Lines" value={show} onChange={(v) => setParams({ show: v === 'all' ? undefined : v })} options={[['all', 'All relations'], ['attack', 'Attack steps only']]} />
        {!root && <Select label="Cloud" value={provider} onChange={(v) => setParams({ provider: v })} options={[['', 'All'], ...Object.entries(PROVIDERS)]} />}
        {root && <Select label="Steps around the resource" value={depth} onChange={(v) => setParams({ depth: v })} options={[['1', '1'], ['2', '2'], ['3', '3'], ['4', '4']]} />}
        {root && <button className="quiet" onClick={() => setParams({ root: undefined, depth: undefined })}>Show everything</button>}
      </div>
      <Load from={graph} rows={12}>{(g) => g.nodes.length ? <Drawing key={root + provider} g={g} text={text.trim().toLowerCase()} attackOnly={show === 'attack'} /> : <Empty title="The map is empty">Run a scan first.</Empty>}</Load>
    </>
  )
}

interface View { x: number; y: number; k: number }

function Drawing({ g, text, attackOnly }: { g: Graph; text: string; attackOnly: boolean }) {
  const [selected, setSelected] = useState<string | null>(null)
  const [hover, setHover] = useState<string | null>(null)
  // Everything an attacker coming from the internet could get to by following attack steps.
  const exposed = useMemo(() => {
    const seen = new Set(['internet'])
    for (let grown = true; grown;) {
      grown = false
      for (const e of g.edges) if (e.likelihood > 0 && seen.has(e.src) && !seen.has(e.dst)) { seen.add(e.dst); grown = true }
    }
    return seen
  }, [g])
  const { layout, edges, hidden } = useMemo(() => {
    const edges = attackOnly ? g.edges.filter((e) => e.likelihood > 0) : g.edges
    const linked = new Set(edges.flatMap((e) => [e.src, e.dst]))
    const nodes = g.nodes.filter((n) => linked.has(n.id))
    return { layout: place(nodes, edges), edges, hidden: g.nodes.length - nodes.length }
  }, [g, attackOnly])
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
    onPointerUp: () => { if (drag.current && !drag.current.moved && !hover) setSelected(null); drag.current = null },
    onPointerCancel: () => { drag.current = null },
  }

  const focus = hover ?? selected
  const lit = useMemo(() => {
    if (!focus) return null
    return new Set([focus, ...edges.filter((e) => e.src === focus || e.dst === focus).flatMap((e) => [e.src, e.dst])])
  }, [focus, edges])
  const matches = (n: Placed) => !text || n.label.toLowerCase().includes(text) || n.id.toLowerCase().includes(text)
  const dim = (id: string) => (lit ? !lit.has(id) : text ? !matches(layout.placed.get(id)!) : false)
  const chosen = selected ? layout.placed.get(selected) : undefined

  return (
    <>
      <div className={chosen ? 'map-wrap with-panel' : 'map-wrap'}>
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
                    onPointerEnter={() => setHover(n.id)} onPointerLeave={() => setHover(null)} onClick={() => { if (!drag.current?.moved) setSelected(n.id) }}
                    onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSelected(n.id) } if (e.key === 'Escape') setSelected(null) }}>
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
        {chosen && <NodePanel n={chosen} edges={edges} placed={layout.placed} pick={setSelected} close={() => setSelected(null)} />}
      </div>
      <p className="map-legend"><span><i className="line attack" />attack step reachable from the internet, thicker is likelier</span><span><i className="line internal" />attack step only for somebody already inside</span><span><i className="line" />relation without attack value</span><span>Drag to move. Hold Ctrl or Cmd while scrolling to zoom.</span>
        {hidden > 0 && <span>{plural(hidden, 'resource')} without {attackOnly ? 'an attack step' : 'relations'} left out.</span>}</p>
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

function NodePanel({ n, edges, placed, pick, close }: { n: Placed; edges: GraphEdge[]; placed: Map<string, Placed>; pick: (id: string) => void; close: () => void }) {
  const list = (items: GraphEdge[], other: 'src' | 'dst') => (
    <ul className="rows">{items.slice(0, 14).map((e, i) => (
      <li key={i}><span><button className="row-link" onClick={() => pick(e[other])}>{placed.get(e[other])?.label ?? e[other]}</button> <small>{e.kind}{e.attrs.ports ? ` ${String(e.attrs.ports)}` : ''}{e.attrs.title ? `: ${String(e.attrs.title)}` : ''}</small></span>{e.likelihood > 0 && <span className="num attack-text">{Math.round(e.likelihood * 100)}%</span>}</li>
    ))}{items.length > 14 && <li className="muted">and {items.length - 14} more</li>}</ul>
  )
  const incoming = edges.filter((e) => e.dst === n.id), outgoing = edges.filter((e) => e.src === n.id)
  const real = n.account !== undefined && n.account !== null
  return (
    <aside className="node-panel" aria-label={`Details of ${n.label}`}>
      <div className="panel-head"><h2>{n.label}</h2><button className="quiet" onClick={close}>Close</button></div>
      <p className="muted">{typeName(n.kind)}{real && `, ${String(n.attrs.region)}`}</p>
      {n.worst && <p><SeverityTag level={n.worst} /> <Link to={`/findings?q=${encodeURIComponent(n.label)}`}>See findings</Link></p>}
      {n.attrs.sensitivity !== undefined && <p>Sensitivity {Math.round(Number(n.attrs.sensitivity) * 100)}% <small>{String(n.attrs.sensitivity_reason)}</small></p>}
      {real && <p className="act"><Link className="button" to={`/inventory?account=${n.account}&uid=${encodeURIComponent(n.id)}`}>Configuration</Link><Link className="button" to={`/map?root=${encodeURIComponent(n.id)}`}>Only its surroundings</Link></p>}
      {incoming.length > 0 && <><h3>Reached from</h3>{list(incoming, 'src')}</>}
      {outgoing.length > 0 && <><h3>Leads to</h3>{list(outgoing, 'dst')}</>}
    </aside>
  )
}
