import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent as RPointerEvent, type ReactNode } from 'react'
import { PROVIDERS, typeName } from '../names'
import type { AttackPath, Graph, GraphNode } from '../types'
import { SeverityShape } from '../marks'
import { COS, drawn, flat, FLOORS, LIP, street, terraces, type Point } from './layout'
import { shapeOf, Shapes } from './glyphs'

const TILE = 56
export type GroupBy = 'provider' | 'region' | 'reach'
export type Lines = 'attack' | 'all' | 'none'

/** Everything somebody on the internet could get to by following attack steps. */
export function reachable(g: Graph): Set<string> {
  const seen = new Set(['internet'])
  for (let grown = true; grown;) { grown = false; for (const e of g.edges) if (e.likelihood > 0 && seen.has(e.src) && !seen.has(e.dst)) { seen.add(e.dst); grown = true } }
  return seen
}
const PLACES: Record<string, string> = { global: 'No region' }

interface Props {
  g: Graph; by?: GroupBy; lines?: Lines; selected?: string | null; onSelect?: (n: GraphNode | null) => void
  /** Paths to draw strongly. Everything that is not on them steps back. */
  routes?: AttackPath[]; cut?: AttackPath[]; match?: (n: GraphNode) => boolean; explore?: boolean; label: string; children?: ReactNode; changed?: Set<string>
}

export function Model({ g, by = 'provider', lines = 'attack', selected, onSelect, routes, cut, match, explore, label, children, changed }: Props) {
  const [hover, setHover] = useState<string | null>(null)
  const reach = useMemo(() => reachable(g), [g])
  const built = useMemo(() => {
    const groupOf = (n: GraphNode) => (n.id === 'internet' ? '' : by === 'provider' ? String(n.attrs.provider ?? 'aws') : by === 'region' ? String(n.attrs.region ?? 'global') : reach.has(n.id) ? 'yes' : 'no')
    const items = g.nodes.map((n) => ({ id: n.id, layer: n.layer, group: groupOf(n) }))
    const names: [string, string][] = by === 'provider' ? Object.entries(PROVIDERS) : by === 'reach' ? [['yes', 'Reachable from outside'], ['no', 'Not reachable']] : [...new Set(items.map((i) => i.group))].filter(Boolean).sort().map((r) => [r, PLACES[r] ?? r])
    const t = terraces(items, g.edges, names)
    const lanes = new Map(g.edges.map((e) => [`${e.src}\n${e.dst}`, drawn(street(t, e.src, e.dst), TILE)]))
    return { t, lanes, order: [...g.nodes].filter((n) => t.spots.has(n.id)).sort((a, b) => { const p = t.spots.get(a.id)!, q = t.spots.get(b.id)!; return p.x + p.y - q.x - q.y }) }
  }, [g, by, reach])
  const { t, lanes, order } = built

  const frame = useMemo(() => {
    const top = t.terraces[0]!.z, corners: Point[] = [{ x: 0, y: 0, z: top + 0.8 }, { x: 0, y: t.length, z: top }, { x: t.depth, y: 0, z: t.terraces.at(-1)!.z }, { x: t.depth, y: t.length, z: t.base }]
    const p = corners.map((c) => flat(c, TILE)), xs = p.map((q) => q[0]), ys = p.map((q) => q[1])
    return { x: Math.min(...xs) - 14, y: Math.min(...ys) - 10, w: Math.max(...xs) - Math.min(...xs) + 28, h: Math.max(...ys) - Math.min(...ys) + 24 }
  }, [t])
  const [view, setView] = useState<{ x: number; y: number; k: number } | null>(null)
  useEffect(() => setView(null), [t])
  const v = view ?? { x: frame.x + frame.w / 2, y: frame.y + frame.h / 2, k: 1 }
  // How many screen pixels one unit of the drawing has, so that names stay readable at every width.
  const [unit, setUnit] = useState(0.7)
  useEffect(() => { const el = svg.current!, o = new ResizeObserver(() => { const r = el.getBoundingClientRect(); if (r.width) setUnit(Math.min(r.width / frame.w, explore ? r.height / frame.h : Infinity)) }); o.observe(el); return () => o.disconnect() }, [frame, explore])
  const type = 11.5 / (unit * v.k ** 0.8), wall = Math.min(18, Math.max(11.5, 10.5 / unit))
  const svg = useRef<SVGSVGElement>(null), drag = useRef<{ x: number; y: number; from: typeof v; moved: boolean } | null>(null), touches = useRef(new Map<number, [number, number]>())
  const scale = () => svg.current?.getScreenCTM()?.a ?? 1
  const zoom = (f: number, cx?: number, cy?: number) => setView((old) => {
    const from = old ?? v, k = Math.min(6, Math.max(0.6, from.k * f)), r = svg.current?.getBoundingClientRect()
    if (cx === undefined || !r) return { ...from, k }
    // The point under the pointer stays where it is.
    const s = scale(), dx = (cx - r.left - r.width / 2) / s, dy = (cy! - r.top - r.height / 2) / s
    return { k, x: from.x + dx - (dx * from.k) / k, y: from.y + dy - (dy * from.k) / k }
  })
  const zoomer = useRef(zoom); zoomer.current = zoom
  useEffect(() => {
    const el = svg.current
    if (!explore || !el) return
    const wheel = (e: WheelEvent) => { if (!e.ctrlKey && !e.metaKey) return; e.preventDefault(); zoomer.current(Math.exp(-e.deltaY / 260), e.clientX, e.clientY) }
    el.addEventListener('wheel', wheel, { passive: false })
    return () => el.removeEventListener('wheel', wheel)
  }, [explore])
  const pointer = explore ? {
    onPointerDown: (e: RPointerEvent<SVGSVGElement>) => { touches.current.set(e.pointerId, [e.clientX, e.clientY]); if (e.button === 0) drag.current = { x: e.clientX, y: e.clientY, from: v, moved: false } },
    onPointerMove: (e: RPointerEvent<SVGSVGElement>) => {
      const t = touches.current, before = t.get(e.pointerId), d = drag.current
      if (!before) return
      if (t.size === 2) {
        const other = [...t].find(([id]) => id !== e.pointerId)![1], was = Math.hypot(before[0] - other[0], before[1] - other[1]), is = Math.hypot(e.clientX - other[0], e.clientY - other[1])
        t.set(e.pointerId, [e.clientX, e.clientY]); if (d) d.moved = true
        zoom(is / Math.max(was, 1), (e.clientX + other[0]) / 2, (e.clientY + other[1]) / 2)
        return
      }
      t.set(e.pointerId, [e.clientX, e.clientY])
      if (!d) return
      const dx = e.clientX - d.x, dy = e.clientY - d.y
      if (!d.moved && Math.hypot(dx, dy) < 5) return
      if (!d.moved) { d.moved = true; try { e.currentTarget.setPointerCapture(e.pointerId) } catch { /* the pointer is gone already */ } }
      const s = scale(); setView({ ...d.from, x: d.from.x - dx / s, y: d.from.y - dy / s })
    },
    onPointerUp: (e: RPointerEvent<SVGSVGElement>) => { touches.current.delete(e.pointerId); if (drag.current && !drag.current.moved && !(e.target as Element).closest('.thing')) onSelect?.(null); setTimeout(() => { drag.current = null }) },
    onPointerCancel: (e: RPointerEvent<SVGSVGElement>) => { touches.current.delete(e.pointerId); drag.current = null },
  } : {}

  // What is in front: the chosen paths, or the neighbours of the tile under the pointer.
  const focus = hover ?? selected ?? null
  const onRoute = useMemo(() => new Set((routes ?? []).flatMap((p) => p.nodes)), [routes])
  const hot = useMemo(() => new Set((routes ?? []).flatMap((p) => p.steps.map((s) => `${s.src}\n${s.dst}`))), [routes])
  const gone = useMemo(() => new Set((cut ?? []).flatMap((p) => p.steps.map((s) => `${s.src}\n${s.dst}`)).filter((k) => !hot.has(k))), [cut, hot])
  const beside = useMemo(() => (focus ? new Set([focus, ...g.edges.filter((e) => e.src === focus || e.dst === focus).flatMap((e) => [e.src, e.dst])]) : null), [focus, g])
  const lit = (n: GraphNode) => (match && !match(n) ? false : focus ? beside!.has(n.id) || (!hover && onRoute.has(n.id)) : routes ? onRoute.has(n.id) || (cut ?? []).some((p) => p.nodes.includes(n.id)) : true)
  const visible = g.edges.flatMap((e) => {
    const key = `${e.src}\n${e.dst}`, d = lanes.get(key), attack = e.likelihood > 0 && reach.has(e.src), near = focus !== null && (e.src === focus || e.dst === focus)
    if (!d) return []
    if (hot.has(key)) return [{ key, d, cls: hover && !near ? 'lane hot off' : 'lane hot', order: 3 }]
    if (gone.has(key)) return [{ key, d, cls: 'lane gone', order: 2 }]
    if (near) return [{ key, d, cls: attack ? 'lane attack on' : 'lane on', order: 2 }]
    if (routes || lines === 'none' || (lines === 'attack' && !attack)) return []
    return [{ key, d, cls: `lane${attack ? ' attack' : ''}${focus ? ' off' : ''}`, order: attack ? 1 : 0 }]
  }).sort((a, b) => a.order - b.order)

  // Names where they fit: first what is in front, then what is serious.
  const names = useMemo(() => {
    const taken: [number, number, number, number][] = [], out: { id: string; x: number; y: number; text: string }[] = [], rank = { critical: 3, high: 2, medium: 1, low: 0 }
    const wanted = order.filter((n) => n.id !== 'internet').map((n) => ({ n, w: (n.id === focus ? 100 : 0) + (onRoute.has(n.id) ? 40 : 0) + (beside?.has(n.id) ? 20 : 0) + (n.worst ? rank[n.worst] * 3 : 0) + (match?.(n) ? 30 : 0) })).sort((a, b) => b.w - a.w)
    for (const { n, w } of wanted) {
      if (w < 6 && v.k < 1.7) continue
      if ((focus || routes) && w < 20 && v.k < 2.4) continue
      const text = n.label.length > 24 ? n.label.slice(0, 22) + '…' : n.label, [x, y0] = flat(t.spots.get(n.id)!, TILE), y = y0 + 15 + type * 0.8, half = text.length * 0.28 * type + 3
      const box: [number, number, number, number] = [x - half, y - type * 0.9, x + half, y + type * 0.3]
      if (taken.some((b) => box[0] < b[2] && box[2] > b[0] && box[1] < b[3] && box[3] > b[1])) continue
      taken.push(box); out.push({ id: n.id, x, y, text })
    }
    return out
  }, [order, focus, onRoute, beside, match, v.k, routes, t, type])

  const stops = order.map((n) => n.id), current = selected && t.spots.has(selected) ? selected : stops[0]
  const key = (e: KeyboardEvent<SVGGElement>, n: GraphNode) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect?.(n) }
    if (e.key === 'Escape' && selected) { e.stopPropagation(); onSelect?.(null) }
    const way = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }[e.key]
    if (!way) return
    e.preventDefault()
    const [x, y] = flat(t.spots.get(n.id)!, 1)
    let best = '', least = Infinity
    for (const m of order) { const [a, b] = flat(t.spots.get(m.id)!, 1), dx = a - x, dy = b - y, along = dx * way[0]! + dy * way[1]!, across = Math.abs(dx * way[1]!) + Math.abs(dy * way[0]!); if (along > 0.05 && along + across * 2.2 < least) { least = along + across * 2.2; best = m.id } }
    if (best) (e.currentTarget.parentElement?.querySelector(`[data-id="${CSS.escape(best)}"]`) as SVGGElement | null)?.focus()
  }
  const corner = (x: number, y: number, z: number) => flat({ x, y, z }, TILE).map((n) => n.toFixed(1)).join(' ')
  const shape = (...p: [number, number, number][]) => `M${p.map((q) => corner(...q)).join('L')}Z`
  const tip = hover ? g.nodes.find((n) => n.id === hover) : undefined
  const box = `${v.x - frame.w / 2 / v.k} ${v.y - frame.h / 2 / v.k} ${frame.w / v.k} ${frame.h / v.k}`
  return (
    <div className={explore ? 'model explore' : 'model'} data-focus={focus || routes || match ? '' : undefined}>
      <svg ref={svg} className="iso" viewBox={box} role="group" aria-label={label} style={explore ? undefined : { aspectRatio: `${frame.w} / ${frame.h}` }} {...pointer}>
        <Shapes />
        {t.terraces.flatMap((f, i) => {
          const blocks = i === 0 ? [{ id: 'street', name: '', y0: 0, y1: t.length }] : t.plots
          return blocks.map((p, n) => (
            <g key={f.layer + p.id} className={`slab ${f.layer}`}>
              <path className="wl" d={shape([f.x0, p.y1, t.base], [f.x1, p.y1, t.base], [f.x1, p.y1, f.z], [f.x0, p.y1, f.z])} />
              <path className="wr" d={shape([f.x1, p.y0, t.base], [f.x1, p.y1, t.base], [f.x1, p.y1, f.z], [f.x1, p.y0, f.z])} />
              <path className="floor" d={shape([f.x0, p.y0, f.z], [f.x1, p.y0, f.z], [f.x1, p.y1, f.z], [f.x0, p.y1, f.z])} />
              {i > 0 && <path className="yard" d={shape([f.x0 + LIP, p.y0 + 0.06, f.z], [f.x1 - LIP, p.y0 + 0.06, f.z], [f.x1 - LIP, p.y1 - 0.06, f.z], [f.x0 + LIP, p.y1 - 0.06, f.z])} />}
              {n === blocks.length - 1 && <text className="engraved" style={{ fontSize: Math.min(wall, ((f.x1 - f.x0 - 0.22) * TILE) / (f.name.length * 0.51)) }} transform={`matrix(${COS} 0.5 0 1 ${corner(f.x0 + 0.12, p.y1, Math.max(f.z - 0.34, t.base + 0.16))})`}>{f.name}</text>}
              {i === t.terraces.length - 1 && <text className="engraved cloud" style={{ fontSize: wall * 1.08 }} transform={`matrix(${COS} -0.5 0 1 ${corner(f.x1, p.y1 - 0.12, Math.max(f.z - 0.38, t.base + 0.14))})`}>{p.name}</text>}
            </g>
          ))
        })}
        <g fill="none" className="lanes">{visible.map((l) => <path key={l.key} d={l.d} className={l.cls} />)}{visible.filter((l) => l.cls === 'lane hot').map((l) => <path key={'f' + l.key} d={l.d} className="flow" />)}</g>
        <g>{order.map((n) => {
          const p = t.spots.get(n.id)!, [x, y] = flat(p, TILE), serious = n.worst === 'critical' || n.worst === 'high'
          const about = `${n.label}, ${typeName(n.kind)}${n.worst ? `, worst finding ${n.worst}` : ''}`
          const props = onSelect ? { tabIndex: n.id === current ? 0 : -1, role: 'button', 'aria-pressed': selected === n.id, 'aria-label': about, onClick: () => { if (!drag.current?.moved) onSelect(n) }, onKeyDown: (e: KeyboardEvent<SVGGElement>) => key(e, n) } : {}
          return (
            <g key={n.id} data-id={n.id} className={`thing ${n.layer}${lit(n) ? '' : ' dim'}${selected === n.id ? ' selected' : ''}${onRoute.has(n.id) ? ' hit' : ''}${changed?.has(n.id) ? ' changed' : ''}`} transform={`translate(${x.toFixed(1)} ${y.toFixed(1)})`} onPointerEnter={(e) => { if (e.pointerType === 'mouse') setHover(n.id) }} onPointerLeave={() => setHover(null)} onFocus={(e) => { if (e.currentTarget.matches(':focus-visible')) setHover(n.id) }} onBlur={() => setHover(null)} {...props}>
              {!onSelect && <title>{about}</title>}
              <path className="pad" d={`M0 ${-0.41 * TILE}L${0.82 * COS * TILE} 0L0 ${0.41 * TILE}L${-0.82 * COS * TILE} 0Z`} />
              <use href={`#iso-${shapeOf(n.kind)}`} transform={`scale(${TILE / 100})`} />
              {serious && <g transform="translate(13 -40)"><circle cx="6" cy="6" r="9.5" className="plate" /><SeverityShape level={n.worst!} /></g>}
              <path className="hit-area" d={`M0 -44L34 -14L34 6L0 24L-34 6L-34 -14Z`} />
            </g>
          )
        })}</g>
        <g className="names" style={{ fontSize: type }}>{names.map((n) => <text key={n.id} x={n.x} y={n.y} textAnchor="middle">{n.text}</text>)}</g>
      </svg>
      {tip && <p className="tip" aria-hidden="true"><b>{tip.label}</b><span>{typeName(tip.kind)}{tip.worst ? `, worst finding ${tip.worst}` : ''}</span></p>}
      {explore && <div className="model-tools"><button onClick={() => zoom(1.35)} aria-label="Zoom in">+</button><button onClick={() => zoom(1 / 1.35)} aria-label="Zoom out">−</button><button onClick={() => setView(null)}>Fit</button></div>}
      {children}
      <ol className="floors-list">{FLOORS.filter(([id]) => t.terraces.some((f) => f.layer === id)).map(([id, name]) => <li key={id}>{name}</li>)}</ol>
    </div>
  )
}
