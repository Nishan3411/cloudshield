/**
 * The architect's model of an account. Every layer is a terrace, one step lower than the layer before it, from
 * the street (the internet) down to the data. Every cloud is a plot that runs across all terraces. The website
 * builds its 3D model from the same numbers.
 *
 * Units are tiles: x runs down the terraces, y along them, z is height.
 */
export interface Item { id: string; layer: string; group: string }
export interface Link { src: string; dst: string }
export interface Point { x: number; y: number; z: number }
export interface Terrace { layer: string; name: string; x0: number; x1: number; z: number }
export interface Plot { id: string; name: string; y0: number; y1: number }
export interface Terraces { spots: Map<string, Point>; terraces: Terrace[]; plots: Plot[]; depth: number; length: number; base: number }

export const FLOORS: [string, string][] = [['internet', 'Internet'], ['network', 'Network'], ['compute', 'Compute'], ['identity', 'Identity'], ['data', 'Data'], ['control', 'Keys and logs']]
/** Free ground behind and in front of each row of tiles. Lines run here. */
export const LIP = 0.42
export const ALLEY = 0.7
const STEP = 0.5

export function terraces(items: Item[], links: Link[], groups: [string, string][]): Terraces {
  const floors = FLOORS.filter(([id]) => id === 'internet' || items.some((n) => n.layer === id))
  const plots = groups.filter(([id]) => items.some((n) => n.group === id && n.layer !== 'internet'))
  const cell = new Map<string, Item[]>()
  for (const n of items) if (n.layer !== 'internet') { const key = `${n.layer}\n${n.group}`; const list = cell.get(key); if (list) list.push(n); else cell.set(key, [n]) }
  const count = (floor: string, plot: string) => cell.get(`${floor}\n${plot}`)?.length ?? 0

  // The widest plot grows until the whole model is about as long as it is deep.
  const most = Math.max(1, ...plots.map(([p]) => Math.max(...floors.map(([f]) => count(f, p)))))
  let widths: number[] = [], depths: number[] = []
  for (let wide = 2; wide <= Math.max(2, most); wide++) {
    widths = plots.map(([p]) => Math.max(2, Math.ceil((Math.max(...floors.map(([f]) => count(f, p))) / most) * wide)))
    depths = floors.map(([f]) => (f === 'internet' ? 1 : Math.max(1, ...plots.map(([p], i) => Math.ceil(count(f, p) / widths[i]!)))))
    const length = widths.reduce((a, b) => a + b, 0) + ALLEY * (plots.length - 1), depth = depths.reduce((a, b) => a + b + 2 * LIP, 0)
    if (length >= depth * 0.95) break
  }

  let y = 0
  const placedPlots: Plot[] = plots.map(([id, name], i) => { const plot = { id, name, y0: y, y1: y + widths[i]! }; y = plot.y1 + ALLEY; return plot })
  const length = Math.max(1, y - ALLEY)
  let x = 0
  const placed: Terrace[] = floors.map(([layer, name], i) => { const t = { layer, name, x0: x, x1: x + depths[i]! + 2 * LIP, z: (floors.length - 1 - i) * STEP }; x = t.x1; return t })

  // Neighbours stand near each other: a few sweeps of sorting by the average position of what a tile is linked to.
  const near = new Map<string, string[]>()
  const join = (a: string, b: string) => { const list = near.get(a); if (list) list.push(b); else near.set(a, [b]) }
  for (const l of links) { join(l.src, l.dst); join(l.dst, l.src) }
  const spots = new Map<string, Point>()
  const settle = (floor: Terrace, plot: Plot, list: Item[]) => list.forEach((n, i) => {
    const wide = plot.y1 - plot.y0, row = Math.floor(i / wide), inRow = Math.min(wide, list.length - row * wide)
    // A row that is not full is spread over the plot.
    spots.set(n.id, { x: floor.x0 + LIP + row + 0.5, y: plot.y0 + ((i - row * wide + 0.5) * wide) / inRow, z: floor.z })
  })
  const each = (fn: (floor: Terrace, plot: Plot, list: Item[]) => void) => placed.forEach((f) => placedPlots.forEach((p) => { const list = cell.get(`${f.layer}\n${p.id}`); if (list) fn(f, p, list) }))
  each(settle)
  for (let sweep = 0; sweep < 6; sweep++) each((floor, plot, list) => {
    const want = new Map(list.map((n) => { const ys = (near.get(n.id) ?? []).flatMap((id) => spots.get(id)?.y ?? []); return [n.id, ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : spots.get(n.id)!.y] }))
    const wide = plot.y1 - plot.y0
    list.sort((a, b) => want.get(a.id)! - want.get(b.id)! || (a.id < b.id ? -1 : 1))
    // Sorted along the plot, then dealt to the rows, so that both rows cover the whole width.
    const rows = Math.ceil(list.length / wide)
    const dealt = Array.from({ length: rows }, (_, r) => list.filter((_, i) => i % rows === r)).flat()
    list.splice(0, list.length, ...dealt)
    settle(floor, plot, list)
  })
  for (const n of items) if (n.layer === 'internet') spots.set(n.id, { x: placed[0]!.x0 + LIP + 0.5, y: length / 2, z: placed[0]!.z })
  return { spots, terraces: placed, plots: placedPlots, depth: x, length, base: -0.55 }
}

const LANES = [-0.2, -0.1, 0, 0.1, 0.2]
function lane(text: string): number { let h = 0; for (let i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) | 0; return LANES[Math.abs(h) % LANES.length]! }

/** The way from a to b along the ground: beside the tiles, never through them, and straight down at every step. */
export function street(t: Terraces, src: string, dst: string): Point[] {
  const a = t.spots.get(src), b = t.spots.get(dst)
  if (!a || !b) return []
  const floorOf = (x: number) => t.terraces.find((f) => x < f.x1 - 1e-6) ?? t.terraces.at(-1)!
  const shift = lane(src + dst), out: Point[] = []
  const go = (x: number, y: number) => {
    const last = out.at(-1)
    if (last && Math.abs(last.x - x) > 1e-6) {
      const down = x > last.x, edges = t.terraces.slice(0, -1).filter((f) => (down ? f.x1 > last.x && f.x1 <= x : f.x1 < last.x && f.x1 >= x))
      for (const f of down ? edges : edges.reverse()) { const next = t.terraces[t.terraces.indexOf(f) + 1]!; out.push({ x: f.x1, y, z: down ? f.z : next.z }, { x: f.x1, y, z: down ? next.z : f.z }) }
    }
    const z = floorOf(x).z, end = out.at(-1)
    if (!end || Math.hypot(end.x - x, end.y - y, end.z - z) > 1e-6) out.push({ x, y, z })
  }
  const fa = floorOf(a.x), fb = floorOf(b.x), street = src === 'internet' || fa.layer === 'internet'
  const side = b.y >= a.y ? 1 : -1
  if (street) {
    // The street touches every plot, so an attack starts opposite its target.
    const y = b.y + (fb === t.terraces[1] && b.x - fb.x0 < LIP + 0.6 ? 0 : 0.5 + shift * 0.5)
    go(a.x, y); go(b.x, y); go(b.x, b.y)
    return out
  }
  const forward = fb.x0 >= fa.x0, corridor = forward ? fa.x1 - LIP / 2 + shift * 0.7 : fa.x0 + LIP / 2 + shift * 0.7
  const front = forward ? fa.x1 - LIP - a.x < 0.6 : a.x - fa.x0 - LIP < 0.6
  const alley = a.y + side * (0.5 + shift * 0.5), into = b.y - side * (0.5 + shift * 0.5)
  go(a.x, a.y)
  if (!front) go(a.x, alley)
  go(corridor, front ? a.y : alley)
  const behind = fa === fb ? (forward ? fa.x1 - LIP - b.x < 0.6 : b.x - fa.x0 - LIP < 0.6) : t.terraces.indexOf(fb) - t.terraces.indexOf(fa) === 1 && b.x - fb.x0 < LIP + 0.6
  if (behind) { go(corridor, b.y); go(b.x, b.y) } else { go(corridor, into); go(b.x, into); go(b.x, b.y) }
  return out
}

// --- isometric projection ----------------------------------------------------------------------------------

export const COS = Math.cos(Math.PI / 6), SIN = 0.5
export const flat = (p: Point, tile: number): [number, number] => [(p.x - p.y) * COS * tile, ((p.x + p.y) * SIN - p.z) * tile]

/** A path with small round corners through the projected points. */
export function drawn(points: Point[], tile: number, radius = 5): string {
  const p = points.map((q) => flat(q, tile))
  if (p.length < 2) return ''
  const near = ([ax, ay]: [number, number], [bx, by]: [number, number]) => { const d = Math.hypot(bx - ax, by - ay) || 1, k = Math.min(radius, d / 2) / d; return `${(ax + (bx - ax) * k).toFixed(1)} ${(ay + (by - ay) * k).toFixed(1)}` }
  let out = `M${p[0]![0].toFixed(1)} ${p[0]![1].toFixed(1)}`
  for (let i = 1; i < p.length - 1; i++) out += `L${near(p[i]!, p[i - 1]!)}Q${p[i]![0].toFixed(1)} ${p[i]![1].toFixed(1)} ${near(p[i]!, p[i + 1]!)}`
  return `${out}L${p.at(-1)![0].toFixed(1)} ${p.at(-1)![1].toFixed(1)}`
}
