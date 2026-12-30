import { useState } from 'react'
import { Model } from '../iso/model'
import { openSel, plural, resource, setParams, useApi, useCloud, useRoute } from '../lib'
import type { AttackPath, ChokePoint, Graph } from '../types'
import { Block, Empty, ErrorNote, Head, Load, Loading, PathScore, Route, Select } from '../ui'

export function AttackPaths() {
  const data = useApi<{ paths: AttackPath[]; choke_points: ChokePoint[] }>('/attack-paths'), graph = useApi<Graph>('/graph')
  return (
    <>
      <Head title="Attack paths" lead="The most likely way from each internet entry point to each sensitive store." />
      <Load from={data} rows={10}>{(d) => d.paths.length === 0 ? <Empty title="No path from the internet to sensitive data was found">This holds for the resources CloudShield can read and the steps it knows.</Empty> : graph.data ? <Content {...d} g={graph.data} /> : graph.error ? <ErrorNote retry={graph.reload}>{graph.error}</ErrorNote> : <Loading rows={10} />}</Load>
    </>
  )
}

function Content({ paths: every, choke_points, g }: { paths: AttackPath[]; choke_points: ChokePoint[]; g: Graph }) {
  const { params } = useRoute(), cloud = useCloud(), [cut, setCut] = useState<string | null>(null)
  const of = new Map(g.nodes.map((n) => [n.id, n.attrs.provider])), paths = every.filter((p) => !cloud || of.get(p.target) === cloud), target = params.get('target') ?? ''
  const targets = [...new Map(paths.map((p) => [p.target, p.target_label]))], shown = paths.filter((p) => !target || p.target === target), picked = shown.find((p) => p.id === params.get('path')) ?? shown[0]
  const key = (c: { src: string; dst: string; kind: string }) => `${c.src}\n${c.dst}\n${c.kind}`, through = cut ? every.filter((p) => p.steps.some((s) => key(s) === cut)) : []
  if (!picked) return <Empty title="No path leads here">Choose another cloud or target.</Empty>
  return (
    <>
      <div className="path-stage">
        <Model g={g} routes={cut ? through : [picked]} onSelect={(n) => { if (n?.account) openSel(resource(n.account, n.id)) }} label={`The model with ${cut ? plural(through.length, 'path') : `the path to ${picked.target_label}`} drawn in red`} />
        <div className="path-detail"><h2>{cut ? `${plural(through.length, 'path')} through one step` : `Internet to ${picked.target_label}`}</h2>
          {cut ? <p>Remove that step and all of them break. They carry {choke_points.find((c) => key(c) === cut)?.score} points of path score together.</p> : <><p className="score-line"><PathScore path={picked} /><span>{Math.round(picked.sensitivity * 100)}% sensitive ({picked.sensitivity_reason})</span></p><Route path={picked} /></>}
        </div>
      </div>
      <div className="halves wide-left">
        <Block title={plural(shown.length, 'path')} action={<Select label="To" inline value={target} onChange={(v) => { setCut(null); setParams({ target: v, path: undefined }) }} options={[['', 'any store'], ...targets.map(([id, name]): [string, string] => [id, name])]} />}
          note="Score = 100 x sensitivity of the target x likelihood of every step. The likelihoods are fixed judgements, listed in docs/ARCHITECTURE.md, not measurements.">
          <ul className="route-list pickable">{shown.map((p) => <li key={p.id} className={!cut && p === picked ? 'on' : ''}><button aria-pressed={!cut && p === picked} aria-label={`Show the path to ${p.target_label}, score ${p.score}`} onClick={() => { setCut(null); setParams({ path: p.id }) }} /><PathScore path={p} /><Route path={p} compact /></li>)}</ul>
        </Block>
        <Block title="Where to cut" note="Single steps that carry several paths.">
          <ul className="cuts">{choke_points.map((c) => <li key={key(c)}><button aria-pressed={cut === key(c)} onClick={() => setCut(cut === key(c) ? null : key(c))}><span><b>{c.src_label}</b><i>{c.kind}</i><b>{c.dst_label}</b></span><small>{plural(c.paths, 'path')}</small></button></li>)}</ul>
        </Block>
      </div>
    </>
  )
}
