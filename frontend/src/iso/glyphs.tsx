import type { ReactNode } from 'react'
import { shapeOf } from './kinds'
import { flat } from './layout'

/** Small buildings, one form for each kind of resource. Three faces, coloured by the classes t, l and r. */
const U = 100 // glyphs are drawn for a tile of 100 units and scaled where they are used
const at = (x: number, y: number, z: number) => flat({ x, y, z }, U).map((n) => n.toFixed(1)).join(' ')
const poly = (points: [number, number, number][], face: string, key: string) => <path key={key} className={face} d={`M${points.map((p) => at(...p)).join('L')}Z`} />

/** A block around (x, y), from z up. */
function box(x: number, y: number, z: number, w: number, d: number, h: number, key: string, faces = ['t', 'l', 'r']): ReactNode[] {
  const a = x - w / 2, b = x + w / 2, c = y - d / 2, e = y + d / 2, u = z + h
  return [
    poly([[a, e, z], [b, e, z], [b, e, u], [a, e, u]], faces[1]!, key + 'l'),
    poly([[b, c, z], [b, e, z], [b, e, u], [b, c, u]], faces[2]!, key + 'r'),
    poly([[a, c, u], [b, c, u], [b, e, u], [a, e, u]], faces[0]!, key + 't'),
  ]
}
/** A round body. In this projection a circle on the ground is an ellipse. */
function drum(x: number, y: number, z: number, r: number, h: number, key: string, top = r): ReactNode[] {
  const [cx, cy] = flat({ x, y, z }, U), [, uy] = flat({ x, y, z: z + h }, U)
  const rx = r * 1.2247 * U, ry = r * 0.7071 * U, tx = top * 1.2247 * U, ty = top * 0.7071 * U
  const f = (n: number) => n.toFixed(1)
  return [
    <path key={key + 'l'} className="l" d={`M${f(cx - rx)} ${f(cy)}A${f(rx)} ${f(ry)} 0 0 0 ${f(cx + rx)} ${f(cy)}L${f(cx + tx)} ${f(uy)}L${f(cx - tx)} ${f(uy)}Z`} />,
    <path key={key + 'r'} className="r" d={`M${f(cx + rx * 0.2)} ${f(cy + ry * 0.98)}A${f(rx)} ${f(ry)} 0 0 0 ${f(cx + rx)} ${f(cy)}L${f(cx + tx)} ${f(uy)}L${f(cx + tx * 0.2)} ${f(uy + ty * 0.98)}Z`} />,
    <ellipse key={key + 't'} className="t" cx={f(cx)} cy={f(uy)} rx={f(tx)} ry={f(ty)} />,
  ]
}
const ball = (x: number, y: number, z: number, r: number, key: string) => { const [cx, cy] = flat({ x, y, z }, U); return [<circle key={key} className="l" cx={cx} cy={cy} r={r * U} />, <circle key={key + 's'} className="t" cx={cx - r * 22} cy={cy - r * 26} r={r * 62} />] }
const line = (points: [number, number, number][], key: string, cls = 'k') => <path key={key} className={cls} d={`M${points.map((p) => at(...p)).join('L')}`} />
const person = (x: number, y: number, s: number, key: string) => [...drum(x, y, 0, 0.15 * s, 0.34 * s, key, 0.07 * s), ...ball(x, y, 0.46 * s, 0.11 * s, key + 'h')]
const slots = (x: number, y: number, w: number, zs: number[], key: string) => zs.map((z) => line([[x - w / 2, y, z], [x + w / 2, y, z]], key + z))

const SHAPES: Record<string, ReactNode[]> = {
  bucket: [...drum(0, 0, 0, 0.2, 0.34, 'a', 0.27), <ellipse key="in" className="k0" cx="0" cy={-34} rx={26} ry={15} />],
  database: [...drum(0, 0, 0, 0.27, 0.13, 'a'), ...drum(0, 0, 0.17, 0.27, 0.13, 'b'), ...drum(0, 0, 0.34, 0.27, 0.13, 'c')],
  server: [...box(0, 0, 0, 0.44, 0.44, 0.58, 'a'), ...slots(0, 0.22, 0.3, [0.16, 0.29, 0.42], 's')],
  function: [poly([[-0.26, 0.2, 0], [0.26, 0.2, 0], [-0.26, 0.2, 0.48]], 'l', 'a'), poly([[0.26, -0.2, 0], [0.26, 0.2, 0], [-0.26, 0.2, 0.48], [-0.26, -0.2, 0.48]], 't', 'b')],
  gate: [...box(-0.02, -0.25, 0, 0.16, 0.14, 0.44, 'a'), ...box(-0.02, 0.25, 0, 0.16, 0.14, 0.44, 'b'), ...box(-0.02, 0, 0.44, 0.18, 0.66, 0.1, 'c')],
  tile: [...box(0, 0, 0, 0.66, 0.66, 0.07, 'a'), line([[-0.11, -0.33, 0.07], [-0.11, 0.33, 0.07]], '1'), line([[0.11, -0.33, 0.07], [0.11, 0.33, 0.07]], '2'), line([[-0.33, -0.11, 0.07], [0.33, -0.11, 0.07]], '3'), line([[-0.33, 0.11, 0.07], [0.33, 0.11, 0.07]], '4')],
  court: [...box(0, 0, 0, 0.72, 0.72, 0.16, 'a'), poly([[-0.25, -0.25, 0.16], [0.25, -0.25, 0.16], [0.25, 0.25, 0.16], [-0.25, 0.25, 0.16]], 'l', 'b'), poly([[-0.25, 0.08, 0.16], [0.08, 0.08, 0.16], [0.08, 0.25, 0.16], [-0.25, 0.25, 0.16]], 't', 'c')],
  person: person(0, 0, 1.15, 'a'),
  people: [...person(-0.16, -0.16, 0.95, 'a'), ...person(-0.05, 0.2, 0.95, 'b'), ...person(0.2, -0.02, 1, 'c')],
  badge: [...box(0, 0, 0, 0.12, 0.4, 0.54, 'a'), <ellipse key="h" className="k0" cx={at(0.06, 0, 0.36).split(' ')[0]} cy={at(0.06, 0, 0.36).split(' ')[1]} rx="7" ry="10" />, line([[0.06, -0.1, 0.16], [0.06, 0.1, 0.16]], 's')],
  tower: [...box(0, 0, 0, 0.42, 0.42, 0.2, 'a'), ...box(0, 0, 0.2, 0.3, 0.3, 0.34, 'b'), ...box(0, 0, 0.54, 0.18, 0.18, 0.26, 'c')],
  safe: [...box(0, 0, 0, 0.44, 0.44, 0.42, 'a'), <ellipse key="d" className="k0" cx={at(0.22, 0, 0.21).split(' ')[0]} cy={at(0.22, 0, 0.21).split(' ')[1]} rx="9" ry="12" transform={`skewY(0)`} />],
  key: [...drum(0, 0, 0, 0.25, 0.1, 'a'), ...drum(0, 0, 0.1, 0.12, 0.3, 'b')],
  sheets: [0, 0.1, 0.2, 0.3].flatMap((z) => box(0, 0, z, 0.46, 0.38, 0.05, 's' + z)),
  disk: [...box(0, 0, 0, 0.5, 0.4, 0.15, 'a'), ...box(0, 0, 0.19, 0.5, 0.4, 0.15, 'b')],
  street: [...drum(0, 0, 0, 0.34, 0.06, 'a'), <ellipse key="1" className="k0" cx="0" cy="-6" rx="28" ry="16" />, <ellipse key="2" className="k0" cx="0" cy="-6" rx="14" ry="8" />],
}

export { shapeOf }

/** Put this once inside an svg. The shapes are then used by reference. */
export const Shapes = () => <defs>{Object.entries(SHAPES).map(([name, parts]) => <g key={name} id={`iso-${name}`}>{parts}</g>)}</defs>

/** One resource as a small picture, for lists and headings. */
export function Glyph({ kind, size = 30 }: { kind: string; size?: number }) {
  return <svg className="iso glyph" viewBox="-46 -72 92 112" width={size} height={size} aria-hidden="true">{SHAPES[shapeOf(kind)]}</svg>
}
