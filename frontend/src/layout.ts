import type { GraphEdge, GraphNode } from './types'

export const LAYERS: [string, string][] = [['internet', 'Internet'], ['network', 'Network'], ['compute', 'Compute'], ['identity', 'Identity'], ['data', 'Data'], ['control', 'Keys and logs']]
export const NODE = { w: 172, h: 26, gapX: 84, gapY: 9, top: 44 }

export interface Placed extends GraphNode { x: number; y: number }

/**
 * Layered drawing: the column is the layer, and within a column nodes are sorted by the average position of
 * their neighbours. A few sweeps in both directions remove most crossings (the barycentre heuristic).
 */
export function place(nodes: GraphNode[], edges: GraphEdge[]): { placed: Map<string, Placed>; width: number; height: number; columns: { name: string; x: number }[] } {
  const used = LAYERS.map(([id, name]) => ({ name, nodes: nodes.filter((n) => n.layer === id).sort((a, b) => a.label.localeCompare(b.label)) })).filter((c) => c.nodes.length)
  const near = new Map<string, string[]>()
  const link = (a: string, b: string) => { const list = near.get(a); if (list) list.push(b); else near.set(a, [b]) }
  for (const e of edges) { link(e.src, e.dst); link(e.dst, e.src) }
  const position = new Map<string, number>()
  const settle = (column: GraphNode[]) => column.forEach((n, i) => position.set(n.id, (i + 0.5) / column.length))
  used.forEach((c) => settle(c.nodes))
  for (let sweep = 0; sweep < 8; sweep++) {
    for (const c of sweep % 2 ? used.toReversed() : used) {
      const wanted = new Map(c.nodes.map((n) => {
        const places = (near.get(n.id) ?? []).map((id) => position.get(id)!)
        return [n.id, places.length ? places.reduce((a, b) => a + b, 0) / places.length : position.get(n.id)!]
      }))
      c.nodes.sort((a, b) => wanted.get(a.id)! - wanted.get(b.id)! || a.label.localeCompare(b.label))
      settle(c.nodes)
    }
  }
  const tallest = Math.max(1, ...used.map((c) => c.nodes.length))
  const inner = tallest * (NODE.h + NODE.gapY)
  const placed = new Map<string, Placed>()
  used.forEach((c, i) => c.nodes.forEach((n, row) => {
    // Short columns are spread out so that lines stay as level as possible.
    const step = Math.min(inner / c.nodes.length, (NODE.h + NODE.gapY) * 2.6)
    const offset = (inner - step * c.nodes.length) / 2
    placed.set(n.id, { ...n, x: 16 + i * (NODE.w + NODE.gapX), y: NODE.top + offset + step * (row + 0.5) - NODE.h / 2 })
  }))
  return { placed, width: 32 + used.length * NODE.w + (used.length - 1) * NODE.gapX, height: NODE.top + inner + 16, columns: used.map((c, i) => ({ name: c.name, x: 16 + i * (NODE.w + NODE.gapX) })) }
}

export function curve(a: Placed, b: Placed): string {
  const ay = a.y + NODE.h / 2, by = b.y + NODE.h / 2
  if (a.x === b.x) {
    // Within a column the line bows out to the right.
    const x = a.x + NODE.w, bow = Math.min(70, 26 + Math.abs(ay - by) / 8)
    return `M${x} ${ay}C${x + bow} ${ay} ${x + bow} ${by} ${x} ${by}`
  }
  const forward = b.x > a.x
  const x1 = forward ? a.x + NODE.w : a.x, x2 = forward ? b.x : b.x + NODE.w
  const mid = (x1 + x2) / 2
  return `M${x1} ${ay}C${mid} ${ay} ${mid} ${by} ${x2} ${by}`
}
