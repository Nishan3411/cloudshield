import { useState } from 'react'
import { plural, useApi } from '../lib'
import type { AttackPath, ChokePoint } from '../types'
import { Empty, Link, Load, PageHead, Panel, Route, Select } from '../ui'

export function AttackPaths() {
  const data = useApi<{ paths: AttackPath[]; choke_points: ChokePoint[] }>('/attack-paths')
  return (
    <>
      <PageHead title="Attack paths" lead="The most likely way from each internet entry point to each sensitive store." />
      <Load from={data} rows={10}>{(d) => d.paths.length === 0 ? <Empty title="No path from the internet to sensitive data was found">This holds for the resources CloudShield can read and the steps it knows.</Empty> : <Content {...d} />}</Load>
    </>
  )
}

function Content({ paths, choke_points }: { paths: AttackPath[]; choke_points: ChokePoint[] }) {
  const [target, setTarget] = useState('')
  const targets = [...new Map(paths.map((p) => [p.target, p.target_label]))]
  const shown = paths.filter((p) => !target || p.target === target)
  return (
    <>
      <Panel title="Where to cut" note="Each line is one step. Removing it breaks the paths that run through it.">
        <div className="scroll"><table><thead><tr><th>From</th><th>Step</th><th>To</th><th className="num">Paths</th><th className="num">Score removed</th></tr></thead><tbody>
          {choke_points.map((c) => <tr key={c.src + c.dst + c.kind}><td><b>{c.src_label}</b></td><td>{c.kind}</td><td><b>{c.dst_label}</b></td><td className="num">{c.paths}</td><td className="num">{c.score}</td></tr>)}
        </tbody></table></div>
      </Panel>
      <Panel title={plural(shown.length, 'path')} note="Score = 100 x sensitivity of the target x likelihood of every step. The likelihoods are fixed judgements, listed in docs/ARCHITECTURE.md, not measurements."
        action={<Select label="Target" value={target} onChange={setTarget} options={[['', 'All'], ...targets.map(([id, name]): [string, string] => [id, name])]} />}>
        <ul className="route-list full">{shown.map((p) => (
          <li key={p.id}>
            <span className={`path-score ${p.level}`}><b>{p.score}</b>{p.level}</span>
            <div><Route path={p} /><p className="note">{p.target_label}: sensitivity {Math.round(p.sensitivity * 100)}% ({p.sensitivity_reason}). <Link to={`/map?root=${encodeURIComponent(p.target)}`}>Show on the map</Link></p></div>
          </li>
        ))}</ul>
      </Panel>
    </>
  )
}
