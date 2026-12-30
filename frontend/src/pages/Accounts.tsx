import { useState, type FormEvent } from 'react'
import { useAction } from '../action'
import { api } from '../api'
import { useApp, useCan } from '../context'
import { shapeOf, Shapes } from '../iso/glyphs'
import { FLOORS } from '../iso/layout'
import { plural, PROVIDERS, refreshAll, useApi } from '../lib'
import type { Account, Finding, Graph, Overview } from '../types'
import { Block, Confirm, Empty, Field, Head, Link, Load, Select, SeverityBar } from '../ui'

export function Accounts() {
  const accounts = useApi<Account[]>('/accounts'), overview = useApi<Overview>('/overview'), graph = useApi<Graph>('/graph'), findings = useApi<{ items: Finding[] }>('/findings?status=open&limit=500')
  const admin = useCan('admin'), analyst = useCan('analyst'), { me, say, fail } = useApp(), [removing, setRemoving] = useState<Account | null>(null)
  const remove = async (a: Account) => { try { await api(`/accounts/${a.id}`, { method: 'DELETE' }); refreshAll(); say(`${a.name} was removed with its inventory and findings.`) } catch (e) { fail(e) } }
  const reset = async () => { try { await api('/demo/reset', { method: 'POST' }); refreshAll(); say('Every simulated fix is undone. Run a scan to see the original findings again.') } catch (e) { fail(e) } }
  return (
    <>
      <Head title="Cloud accounts" lead="What CloudShield reads, and how much of it the last scan could see." />
      <svg width="0" height="0" className="sr-only" aria-hidden="true"><Shapes /></svg>
      <Load from={accounts} rows={8}>{(all) => all.length === 0 ? <Empty title="No account is connected" /> : (
        <ul className="accounts">{all.map((a) => {
          const report = overview.data?.scan?.summary.accounts?.find((r) => r.account === a.id), nodes = graph.data?.nodes.filter((n) => n.account === a.id) ?? [], mine = findings.data?.items.filter((f) => f.account === a.id) ?? []
          return (
            <li key={a.id}>
              <div className="account-head"><div><h2>{a.name}</h2><p className="muted">{PROVIDERS[a.provider]}{a.mode === 'demo' ? ', invented data' : ', read-only'}{Object.entries(a.options).map(([k, v]) => `, ${k.replaceAll('_', ' ')} ${Array.isArray(v) ? v.join(' ') : String(v)}`).join('')}</p></div>{admin && <button onClick={() => setRemoving(a)}>Remove</button>}</div>
              <div className="account-body">
                <ol className="stack" aria-label="Resources by layer">{FLOORS.slice(1).map(([id, name]) => { const list = nodes.filter((n) => n.layer === id); return <li key={id}><span>{name}</span><span className="stack-things"><svg className="iso" viewBox={`-30 -46 ${Math.max(60, list.length * 38 + 22)} 70`} height="34" aria-hidden="true">{list.map((n, i) => <use key={n.id} href={`#iso-${shapeOf(n.kind)}`} transform={`translate(${i * 38} 0) scale(.5)`} className={n.worst === 'critical' || n.worst === 'high' ? 'hurt' : undefined} />)}</svg></span><b>{list.length}</b></li> })}</ol>
                <dl className="numbers"><div><dt>Resources</dt><dd><b>{a.resources}</b></dd></div><div><dt>Open findings</dt><dd><Link to={`/findings?cloud=${a.provider}`}><b>{mine.length}</b></Link><SeverityBar counts={Object.fromEntries((['critical', 'high', 'medium', 'low'] as const).map((s) => [s, mine.filter((f) => f.severity === s).length]))} /></dd></div>
                  <div><dt>Last scan</dt><dd className="words">{!report ? 'not read yet' : report.status === 'complete' ? <span className="ok">read completely</span> : <span className="bad">{report.status}</span>}</dd></div></dl>
              </div>
              {report && report.error_count > 0 && <p className="callout">{plural(report.error_count, 'call was', 'calls were')} refused: {report.errors.slice(0, 4).map((e) => `${e.call} (${e.code})`).join(', ')}. Checks that need them are reported as unknown, never as passed.</p>}
            </li>
          )
        })}</ul>
      )}</Load>
      {analyst && accounts.data?.some((a) => a.mode === 'demo') && <Block title="Start the demo again" note="Takes back every simulated fix. The scans so far stay in the history."><button onClick={reset}>Undo all simulated fixes</button></Block>}
      {admin && (me.live ? <AddAccount /> : (
        <Block title="Connect a real account"><p>Live collection is off, so CloudShield does not look for cloud credentials on this machine. Start it with <code>CLOUDSHIELD_ENABLE_LIVE=true</code> to add AWS, Azure or Google Cloud accounts. Every call is read-only, and the permissions each cloud needs are in <code>docs/permissions</code>.</p><p className="note">No real account has been scanned with this version yet. Try it on a test account first.</p></Block>
      ))}
      {removing && <Confirm title={`Remove ${removing.name}?`} yes="Remove the account" danger onYes={() => void remove(removing)} onClose={() => setRemoving(null)}><p>Its {plural(removing.resources, 'resource')}, their history and their findings are deleted from CloudShield. Nothing changes in the cloud. This cannot be undone.</p></Confirm>}
    </>
  )
}

function AddAccount() {
  const [provider, setProvider] = useState('aws')
  const { run, feedback } = useAction()
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const element = e.currentTarget
    const form = new FormData(element)
    const text = (key: string) => String(form.get(key) ?? '').trim()
    const options = provider === 'aws' ? { regions: text('regions').split(/[\s,]+/).filter(Boolean), role_arn: text('role_arn'), external_id: text('external_id'), profile: text('profile') } : provider === 'azure' ? { subscription_id: text('subscription_id') } : { project_id: text('project_id') }
    void run(() => api('/accounts', { body: { provider, name: text('name'), options } }), 'Account added. Run a scan to read it.').then((ok) => ok && element.reset())
  }
  return (
    <Block title="Connect a real account" note="CloudShield stores references such as a role ARN, never keys. The credentials come from the standard lookup of each cloud's SDK on this server.">
      <form className="inline-form" onSubmit={submit}>
        <Select label="Cloud" value={provider} onChange={setProvider} options={Object.entries(PROVIDERS)} />
        <Field label="Name">{(p) => <input {...p} name="name" required maxLength={80} />}</Field>
        {provider === 'aws' && <>
          <Field label="Regions" hint="Separated by commas">{(p) => <input {...p} name="regions" defaultValue="eu-west-1" required />}</Field>
          <Field label="Role to assume" hint="Optional ARN of a role with the policy in docs/permissions/aws-policy.json">{(p) => <input {...p} name="role_arn" spellCheck={false} />}</Field>
          <Field label="External ID" hint="Optional">{(p) => <input {...p} name="external_id" />}</Field>
          <Field label="Profile" hint="Optional name of a profile in the server's AWS configuration">{(p) => <input {...p} name="profile" />}</Field>
        </>}
        {provider === 'azure' && <Field label="Subscription ID">{(p) => <input {...p} name="subscription_id" required spellCheck={false} />}</Field>}
        {provider === 'gcp' && <Field label="Project ID">{(p) => <input {...p} name="project_id" required spellCheck={false} />}</Field>}
        {feedback}
        <div className="act"><button className="primary">Connect</button></div>
      </form>
    </Block>
  )
}

