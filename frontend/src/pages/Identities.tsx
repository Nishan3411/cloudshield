import { Fragment, useState, type FormEvent } from 'react'
import { api } from '../api'
import { Glyph } from '../iso/glyphs'
import { plural, resource, setParams, tail, useApi, useCloud, useRoute } from '../lib'
import type { Iam } from '../types'
import { Block, Empty, ErrorNote, Escalation, Field, Head, Load, Open, Search, Tabs } from '../ui'

type Tab = 'access' | 'escalation' | 'test'

const MEANING: Record<string, string> = {
  allowed: 'A statement allows this and nothing denies it.',
  conditional: 'This depends on a condition the request context does not settle.',
  implicit_deny: 'No statement allows this, and AWS denies by default.',
  explicit_deny: 'A Deny statement matches, which overrides every Allow.',
}

export function Identities() {
  const { params } = useRoute()
  const tab = (params.get('tab') ?? 'access') as Tab
  const iam = useApi<Iam>('/iam'), cloud = useCloud()
  return (
    <>
      <Head title="Identities" lead="AWS users and roles, evaluated from their policies, groups, boundaries and the policies on the data itself." />
      <Tabs label="Identity views" value={tab} onChange={(t) => setParams({ tab: t === 'access' ? undefined : t })} tabs={[['access', 'Who can reach what'], ['escalation', 'Ways to become administrator'], ['test', 'Ask a question']]} />
      {cloud && cloud !== 'aws' && <p className="callout">This page covers AWS. Role assignments in Azure and Google Cloud are used for the attack paths, without judging single permissions.</p>}
      <Load from={iam} rows={10}>{(d) => d.principals.length === 0 ? <Empty title="No AWS identity in the inventory" /> : tab === 'access' ? <Matrix d={d} /> : tab === 'escalation' ? <Paths d={d} /> : <Question d={d} />}</Load>
    </>
  )
}

const LETTERS: [string, string, string][] = [['read', 'R', 'read'], ['write', 'W', 'write'], ['admin', 'A', 'change who has access']]

function Matrix({ d }: { d: Iam }) {
  const [text, setText] = useState(''), [only, setOnly] = useState('')
  const cell = new Map(d.access.map((a) => [a.principal + '\n' + a.resource, a])), account = new Map(d.principals.map((p) => [p.arn, p.account]))
  const reached = d.resources.filter((r) => d.access.some((a) => a.resource === r.uid)), count = (arn: string) => d.access.filter((a) => a.principal === arn).length
  const rows = d.principals.filter((p) => p.name.toLowerCase().includes(text.trim().toLowerCase()) && (!only || cell.has(p.arn + '\n' + only))).sort((a, b) => count(b.arn) - count(a.arn) || a.name.localeCompare(b.name))
  return (
    <Block note="R read, W write, A change who has access. A dotted letter depends on a condition that the scan cannot decide. Choose a store to see only the identities that reach it.">
      <div className="filters"><Search label="Find an identity" value={text} onChange={setText} placeholder="User or role" />{only && <button onClick={() => setOnly('')}>Only {tail(only)}: show all</button>}</div>
      {!rows.length ? <Empty title="No identity matches" /> : <div className="scroll"><table className="matrix">
        <caption className="sr-only">Access of each identity to each data store</caption>
        <thead><tr><th>Identity</th>{reached.map((r) => <th key={r.uid} className="slant"><button aria-pressed={only === r.uid} title={r.uid} onClick={() => setOnly(only === r.uid ? '' : r.uid)}>{r.name}</button></th>)}</tr></thead>
        <tbody>{rows.map((p) => (
          <tr key={p.arn}>
            <th scope="row"><span className="with-glyph"><Glyph kind={`aws.iam.${p.kind}`} /><span><Open sel={resource(account.get(p.arn) ?? 0, p.arn)}>{p.name}</Open><small>{d.admins.includes(p.arn) ? 'administrator' : p.kind}{p.console && p.mfa === false ? ', no MFA' : ''}{d.incomplete.includes(p.arn) ? ', policies partly unreadable' : ''}</small></span></span></th>
            {reached.map((r) => {
              const a = cell.get(p.arn + '\n' + r.uid), words = LETTERS.filter(([k]) => a?.access[k]).map(([k, , text]) => text + (a!.access[k] === 'conditional' ? ' (conditional)' : ''))
              return <td key={r.uid} className={only === r.uid ? 'on' : undefined}>{a && <span className="access" role="img" aria-label={`${p.name} can ${words.join(', ')} ${r.name}`} title={[words.join(', '), ...a.notes].join('\n')}>{LETTERS.map(([k, letter]) => a.access[k] ? <i key={k} className={`${k} ${a.access[k]}`}>{letter}</i> : <i key={k} />)}</span>}</td>
            })}
          </tr>
        ))}</tbody>
      </table></div>}
    </Block>
  )
}

function Paths({ d }: { d: Iam }) {
  return (
    <Block title={plural(d.escalation.length, 'identity', 'identities') + ' can become administrator'} note={`${plural(d.admins.length, 'identity is', 'identities are')} administrator by design: ${d.admins.map(tail).join(', ') || 'none'}.`}>
      {d.escalation.length === 0 ? <Empty title="No way up was found">None of the known techniques works for an identity that is not already an administrator.</Empty> : (
        <ul className="route-list full">{d.escalation.map((e) => <li key={e.principal}><span className="path-score"><b>{e.hops}</b>{e.hops === 1 ? 'step' : 'steps'}</span><Escalation start={e.principal} steps={e.steps} target={e.target} /></li>)}</ul>
      )}
    </Block>
  )
}

interface Reason { policy: string; sid: string; effect: string; [part: string]: unknown }
interface Answer { decision: string; reasons: Reason[]; notes: string[]; resource_in_inventory: boolean }

/** One policy statement that took part in the decision, with only the parts it has. */
function StatementCard({ reason }: { reason: Reason }) {
  const parts = ['Action', 'NotAction', 'Resource', 'NotResource', 'Condition'].filter((k) => reason[k])
  return (
    <div className="statement">
      <p><b>{reason.effect}</b> in {reason.policy}, {reason.sid}</p>
      <dl>{parts.map((k) => <Fragment key={k}><dt>{k}</dt><dd><code>{Array.isArray(reason[k]) ? (reason[k] as string[]).join(', ') : JSON.stringify(reason[k])}</code></dd></Fragment>)}</dl>
    </div>
  )
}

function Question({ d }: { d: Iam }) {
  const [answer, setAnswer] = useState<Answer>()
  const [error, setError] = useState<string>()
  const ask = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    const context: Record<string, string> = {}
    for (const line of String(form.get('context')).split('\n')) {
      const at = line.indexOf('=')
      if (at > 0) context[line.slice(0, at).trim()] = line.slice(at + 1).trim()
    }
    setError(undefined)
    try {
      setAnswer(await api<Answer>('/iam/evaluate', { body: { principal: form.get('principal'), action: form.get('action'), resource: form.get('resource'), context } }))
    } catch (problem) { setAnswer(undefined); setError((problem as Error).message) }
  }
  const store = d.resources.find((r) => r.type === 'aws.s3.bucket')
  return (
    <div className="halves">
      <Block title="Can this identity do that?">
        <form className="inline-form" onSubmit={ask}>
          <Field label="Identity">{(p) => <select {...p} name="principal">{d.principals.map((x) => <option key={x.arn} value={x.arn}>{x.name} ({x.kind})</option>)}</select>}</Field>
          <Field label="Action">{(p) => <input {...p} name="action" defaultValue="s3:GetObject" required pattern="[A-Za-z0-9\-]+:[A-Za-z0-9]+" spellCheck={false} />}</Field>
          <Field label="Resource ARN">{(p) => <input {...p} name="resource" defaultValue={store ? `${store.uid}/report.pdf` : ''} required spellCheck={false} />}</Field>
          <Field label="Request context" hint="Optional, one key=value per line, for example aws:MultiFactorAuthPresent=true">{(p) => <textarea {...p} name="context" rows={3} spellCheck={false} />}</Field>
          <div className="act"><button className="primary">Evaluate</button></div>
        </form>
      </Block>
      <Block title="Answer">
        {error && <ErrorNote>{error}</ErrorNote>}
        {!answer && !error && <Empty title="No question yet">The answer names the statements that decided it.</Empty>}
        {answer && <div role="status">
          <p className={`verdict ${answer.decision.includes('deny') ? 'deny' : answer.decision}`}>{answer.decision.replace('_', ' ')}</p>
          <p>{MEANING[answer.decision]}</p>
          {answer.reasons.map((r, i) => <StatementCard key={i} reason={r} />)}
          {answer.notes.length > 0 && <><h3>Notes</h3><ul>{answer.notes.map((r, i) => <li key={i}>{r}</li>)}</ul></>}
          {!answer.resource_in_inventory && <p className="note">This resource is not in the inventory, so a policy attached to it could not be considered.</p>}
        </div>}
      </Block>
    </div>
  )
}
