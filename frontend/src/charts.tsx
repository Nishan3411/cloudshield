import { useState } from 'react'
import { longDate, shortDate, useWidth } from './lib'
import type { TrendPoint } from './types'

/** The score on a drafting rule from 0 to 100. */
export function Ruler({ score, previous }: { score: number; previous: number | null }) {
  return (
    <svg className="ruler" viewBox="0 0 420 46" role="img" aria-label={`Security score ${score} of 100${previous === null ? '' : `, previously ${previous}`}`}>
      <line x1="10" x2="410" y1="26" y2="26" className="rule" />
      {Array.from({ length: 51 }, (_, i) => <line key={i} x1={10 + i * 8} x2={10 + i * 8} y1="26" y2={i % 5 ? 30 : 34} className="rule" />)}
      {[0, 20, 40, 60, 80, 100].map((n) => <text key={n} x={10 + n * 4} y="45" textAnchor="middle">{n}</text>)}
      {previous !== null && previous !== score && (
        <><line x1={10 + previous * 4} x2={10 + score * 4} y1="26" y2="26" className={score > previous ? 'gain' : 'loss'} /><circle cx={10 + previous * 4} cy="26" r="3.5" className="was" /></>
      )}
      <path d={`M${10 + score * 4} 24l-7-13h14z`} className="needle" />
    </svg>
  )
}

const H = 210, PAD = { top: 14, right: 46, bottom: 26, left: 34 }

/** Score over time. One series, so the title names it and there is no legend. */
export function Trend({ points, picked, onPick }: { points: TrendPoint[]; picked?: number; onPick?: (scan: number) => void }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const [active, setActive] = useState<number | null>(null)
  const data = points.filter((p): p is TrendPoint & { score: number } => p.score !== null)
  const t0 = Date.parse(data[0]?.at ?? ''), t1 = Date.parse(data.at(-1)?.at ?? '')
  const inner = Math.max(width - PAD.left - PAD.right, 1)
  const x = (p: TrendPoint) => PAD.left + (t1 === t0 ? inner : ((Date.parse(p.at) - t0) / (t1 - t0)) * inner)
  const y = (score: number) => PAD.top + (1 - score / 100) * (H - PAD.top - PAD.bottom)
  const nearest = (px: number) => data.reduce((best, p, i) => (Math.abs(x(p) - px) < Math.abs(x(data[best]!) - px) ? i : best), 0)
  const shown = active === null ? undefined : data[active]
  const last = data.at(-1)
  const open = (p: TrendPoint) => Object.values(p.open).reduce((a, b) => a + (b ?? 0), 0), pick = () => { if (shown) onPick?.(shown.scan) }
  return (
    <>
    <div className="chart" ref={ref}>
      {width > 0 && last && (
        <svg width={width} height={H} role="img" tabIndex={0}
          aria-label={`Security score over ${data.length} scans, from ${data[0]!.score} to ${last.score}. Use the arrow keys to read values${onPick ? ' and Enter to open a scan' : ''}.`}
          onPointerMove={(e) => setActive(nearest(e.clientX - e.currentTarget.getBoundingClientRect().left))} onPointerLeave={() => setActive(null)} onBlur={() => setActive(null)} onClick={pick} style={onPick ? { cursor: 'pointer' } : undefined}
          onKeyDown={(e) => { if (e.key === 'Enter') pick(); const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0; if (d) { e.preventDefault(); setActive((i) => Math.min(Math.max((i ?? data.length - 1) + (i === null ? 0 : d), 0), data.length - 1)) } }}>
          {[0, 25, 50, 75, 100].map((n) => <g key={n}><line x1={PAD.left} x2={width - PAD.right} y1={y(n)} y2={y(n)} className="grid" /><text x={PAD.left - 8} y={y(n) + 4} textAnchor="end">{n}</text></g>)}
          {data.filter((_, i) => i === 0 || i === data.length - 1).map((p, i) => <text key={i} x={x(p)} y={H - 6} textAnchor={i || data.length === 1 ? 'end' : 'start'}>{shortDate(p.at)}</text>)}
          <polyline points={data.map((p) => `${x(p)},${y(p.score)}`).join(' ')} className="series" />
          {data.map((p, i) => <circle key={p.scan} cx={x(p)} cy={y(p.score)} r={i === active ? 6 : 4} className={`dot${p.demo_timeline ? ' invented' : ''}${p.scan === picked ? ' picked' : ''}`} />)}
          {shown && <line x1={x(shown)} x2={x(shown)} y1={PAD.top} y2={H - PAD.bottom} className="crosshair" />}
          <text x={x(last) + 9} y={y(last.score) + 4} className="strong">{last.score}</text>
        </svg>
      )}
      {shown && (
        <div className="tooltip" style={{ left: Math.min(Math.max(x(shown), 90), width - 90) }} role="status">
          <strong>{shown.score}</strong> <span>{longDate(shown.at)}</span>
          <span>{open(shown)} open findings{shown.demo_timeline ? ', invented history' : ''}</span>
        </div>
      )}
    </div>
    <details className="as-table"><summary>Show as a table</summary><table className="plain"><thead><tr><th>Scan</th><th>Time</th><th className="num">Score</th><th className="num">Open findings</th></tr></thead><tbody>{[...data].reverse().map((p) => <tr key={p.scan}><td>{p.scan}</td><td>{longDate(p.at)}</td><td className="num">{p.score}</td><td className="num">{open(p)}</td></tr>)}</tbody></table></details>
    </>
  )
}
