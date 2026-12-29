import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { longDate, plural, PROVIDERS, refreshAll, setParams, useApi, useRoute } from '../lib'
import type { Account, Me, Role, User } from '../types'
import { Empty, ErrorNote, Field, Load, PageHead, Panel, Select, Status, Tabs } from '../ui'

type Tab = 'accounts' | 'password' | 'users' | 'audit'

export function Settings({ me }: { me: Me }) {
  const { params } = useRoute()
  const tabs: [Tab, string][] = [['accounts', 'Cloud accounts'], ['password', 'Password'], ...(me.role === 'admin' ? ([['users', 'Users'], ['audit', 'Audit log']] as [Tab, string][]) : [])]
  const tab = tabs.find(([id]) => id === params.get('tab'))?.[0] ?? 'accounts'
  return (
    <>
      <PageHead title="Settings" lead={`CloudShield ${me.version}, ${me.policies} checks. You are signed in as ${me.username} (${me.role}).`} />
      <Tabs label="Settings" tabs={tabs} value={tab} onChange={(t) => setParams({ tab: t === 'accounts' ? undefined : t })} />
      {tab === 'accounts' && <Accounts me={me} />}
      {tab === 'password' && <Password />}
      {tab === 'users' && me.role === 'admin' && <Users me={me} />}
      {tab === 'audit' && me.role === 'admin' && <Audit />}
    </>
  )
}

/** Runs a request and keeps its error message for the form. */
function useAction() {
  const [error, setError] = useState<string>()
  const [done, setDone] = useState<string>()
  const run = async (work: () => Promise<unknown>, message?: string) => {
    setError(undefined)
    setDone(undefined)
    try { await work(); setDone(message); refreshAll(); return true } catch (e) { setError((e as Error).message); return false }
  }
  return { run, feedback: <>{error && <ErrorNote>{error}</ErrorNote>}{done && <p className="callout" role="status">{done}</p>}</> }
}

function Accounts({ me }: { me: Me }) {
  const accounts = useApi<Account[]>('/accounts')
  const forwarding = useApi<{ enabled: boolean; waiting: number; last_error: string | null }>('/forwarding')
  const { run, feedback } = useAction()
  const hasDemo = accounts.data?.some((a) => a.mode === 'demo')
  return (
    <>
      <Panel title="Connected accounts">
        {feedback}
        <Load from={accounts} rows={3}>{(all) => all.length === 0 ? <Empty title="No account is connected" /> : (
          <div className="scroll"><table><thead><tr><th>Name</th><th>Cloud</th><th>Source</th><th className="num">Resources</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>
            {all.map((a) => <tr key={a.id}><td><b>{a.name}</b><br /><small>{Object.entries(a.options).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : String(v)}`).join('; ')}</small></td><td>{PROVIDERS[a.provider]}</td><td><Status status={a.mode} /></td><td className="num">{a.resources}</td>
              <td>{me.role === 'admin' && <button className="quiet" onClick={() => confirm(`Remove ${a.name} with its inventory and findings?`) && run(() => api(`/accounts/${a.id}`, { method: 'DELETE' }), 'Account removed.')}>Remove</button>}</td></tr>)}
          </tbody></table></div>
        )}</Load>
        {hasDemo && me.role !== 'viewer' && <p className="act"><button onClick={() => run(() => api('/demo/reset', { method: 'POST' }), 'The simulated fixes are undone. Run a scan to see the original findings again.')}>Undo all simulated fixes</button></p>}
      </Panel>
      {me.role === 'admin' && (me.live ? <AddAccount /> : (
        <Panel title="Connect a real account"><p>Live collection is off, so CloudShield does not look for cloud credentials on this machine. Start it with <code>CLOUDSHIELD_ENABLE_LIVE=true</code> to add AWS, Azure or Google Cloud accounts. Every call is read-only; the permissions each cloud needs are in <code>docs/permissions</code>.</p></Panel>
      ))}
      <Panel title="Forwarding to SentinelX"><Load from={forwarding} rows={1}>{(f) => <p>{f.enabled ? `On. ${plural(f.waiting, 'event')} waiting${f.last_error ? `, last problem: ${f.last_error}` : ''}.` : <>Off. Set <code>SENTINELX_URL</code> and <code>SENTINELX_TOKEN</code> to send finding events there after each scan.</>}</p>}</Load></Panel>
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
    <Panel title="Connect a real account" note="CloudShield stores references such as a role ARN, never keys. The credentials come from the standard lookup of each cloud's SDK on this server.">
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
    </Panel>
  )
}

function Password() {
  const { run, feedback } = useAction()
  return (
    <Panel title="Change your password" note="Other sessions of yours are signed out.">
      <form className="inline-form" onSubmit={(e) => {
        e.preventDefault()
        const element = e.currentTarget
        const form = new FormData(element)
        void run(() => api('/me/password', { body: { current: form.get('current'), new: form.get('new') } }), 'Password changed.').then((ok) => ok && element.reset())
      }}>
        <Field label="Current password">{(p) => <input {...p} name="current" type="password" autoComplete="current-password" required />}</Field>
        <Field label="New password" hint="At least 12 characters">{(p) => <input {...p} name="new" type="password" autoComplete="new-password" minLength={12} maxLength={200} required />}</Field>
        {feedback}
        <div className="act"><button className="primary">Change password</button></div>
      </form>
    </Panel>
  )
}

const ROLES: [Role, string][] = [['viewer', 'Viewer: reads everything'], ['analyst', 'Analyst: scans and accepts risks'], ['admin', 'Administrator: also users and accounts']]

function Users({ me }: { me: Me }) {
  const users = useApi<User[]>('/users')
  const { run, feedback } = useAction()
  const change = (u: User, body: object, text: string) => run(() => api(`/users/${u.id}`, { method: 'PATCH', body }), text)
  return (
    <>
      <Panel title="Users">
        {feedback}
        <Load from={users} rows={3}>{(all) => (
          <div className="scroll"><table><thead><tr><th>Username</th><th>Role</th><th>Added</th><th>State</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>
            {all.map((u) => <tr key={u.id}><td><b>{u.username}</b></td>
              <td>{u.username === me.username ? u.role : <select aria-label={`Role of ${u.username}`} value={u.role} onChange={(e) => change(u, { role: e.target.value }, `${u.username} is now ${e.target.value}.`)}>{ROLES.map(([r]) => <option key={r}>{r}</option>)}</select>}</td>
              <td className="nowrap">{longDate(u.created_at)}</td><td><Status status={u.disabled ? 'disabled' : 'active'} /></td>
              <td>{u.username !== me.username && <button className="quiet" onClick={() => change(u, { disabled: !u.disabled }, `${u.username} is ${u.disabled ? 'enabled' : 'disabled'}.`)}>{u.disabled ? 'Enable' : 'Disable'}</button>}</td></tr>)}
          </tbody></table></div>
        )}</Load>
      </Panel>
      <Panel title="Add a user"><AddUser /></Panel>
    </>
  )
}

function AddUser() {
  const { run, feedback } = useAction()
  return (
    <form className="inline-form" onSubmit={(e) => {
      e.preventDefault()
      const element = e.currentTarget
      const form = new FormData(element)
      void run(() => api('/users', { body: { username: form.get('username'), password: form.get('password'), role: form.get('role') } }), 'User added.').then((ok) => ok && element.reset())
    }}>
      <Field label="Username">{(p) => <input {...p} name="username" autoComplete="off" required maxLength={64} />}</Field>
      <Field label="First password" hint="At least 12 characters">{(p) => <input {...p} name="password" type="password" autoComplete="new-password" minLength={12} maxLength={200} required />}</Field>
      <Field label="Role">{(p) => <select {...p} name="role">{ROLES.map(([r, text]) => <option key={r} value={r}>{text}</option>)}</select>}</Field>
      {feedback}
      <div className="act"><button className="primary">Add user</button></div>
    </form>
  )
}

function Audit() {
  const log = useApi<{ at: string; username: string; action: string; detail: string }[]>('/audit?limit=200')
  return (
    <Panel title="Audit log" note="The last 200 entries.">
      <Load from={log}>{(all) => all.length === 0 ? <Empty title="Nothing has happened yet" /> : (
        <div className="scroll"><table><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Detail</th></tr></thead><tbody>
          {all.map((r, i) => <tr key={i}><td className="nowrap">{longDate(r.at)}</td><td>{r.username}</td><td>{r.action.replaceAll('_', ' ')}</td><td><small>{r.detail}</small></td></tr>)}
        </tbody></table></div>
      )}</Load>
    </Panel>
  )
}
