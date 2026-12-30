import type { FormEvent } from 'react'
import { useAction } from '../action'
import { api } from '../api'
import { useApp, type Theme } from '../context'
import { longDate, setParams, useApi, useRoute } from '../lib'
import type { Me, Role, User } from '../types'
import { Block, DataTable, Empty, Field, Head, Load, Status, Switch, Tabs, type Density } from '../ui'

type Tab = 'you' | 'password' | 'users' | 'audit'

export function Settings() {
  const { params } = useRoute(), { me } = useApp()
  const tabs: [Tab, string][] = [['you', 'Preferences'], ['password', 'Password'], ...(me.role === 'admin' ? ([['users', 'Users'], ['audit', 'Audit log']] as [Tab, string][]) : [])], tab = tabs.find(([id]) => id === params.get('tab'))?.[0] ?? 'you'
  return (
    <>
      <Head title="Settings" lead={`CloudShield ${me.version}, ${me.policies} checks. You are signed in as ${me.username} (${me.role}).`} />
      <Tabs label="Settings" tabs={tabs} value={tab} onChange={(t) => setParams({ tab: t === 'you' ? undefined : t, page: undefined, sort: undefined })} />
      {tab === 'you' && <Preferences />}
      {tab === 'password' && <Password />}
      {tab === 'users' && me.role === 'admin' && <Users me={me} />}
      {tab === 'audit' && me.role === 'admin' && <Audit />}
    </>
  )
}

const KEYS: [string, string][] = [['Ctrl or Cmd + K', 'Search and commands'], ['/', 'The same, while you are not typing'], ['Up, Down, J, K', 'Move through a table'], ['Enter', 'Open the row'], ['Arrow keys', 'Move from resource to resource on the model'], ['Esc', 'Close the details']]
function Preferences() {
  const { theme, setTheme, density, setDensity } = useApp()
  return (
    <div className="halves">
      <Block title="How it looks" note="Kept in this browser.">
        <div className="pref"><span>Theme</span><Switch<Theme> label="Theme" value={theme} onChange={setTheme} options={[['light', 'Paper'], ['dark', 'Blueprint']]} /></div>
        <div className="pref"><span>Tables</span><Switch<Density> label="Tables" value={density} onChange={setDensity} options={[['comfortable', 'Comfortable'], ['compact', 'Compact']]} /></div>
        <div className="pref"><span>First task on the overview</span><button onClick={() => { localStorage.removeItem('cs-first-task-done'); location.assign('/') }}>Show it again</button></div>
      </Block>
      <Block title="Keys"><dl className="facts-list">{KEYS.map(([k, what]) => <div key={k}><dt><kbd>{k}</kbd></dt><dd>{what}</dd></div>)}</dl></Block>
    </div>
  )
}

function Password() {
  const { run, feedback } = useAction()
  return (
    <Block title="Change your password" note="Other sessions of yours are signed out.">
      <form className="inline-form" onSubmit={(e: FormEvent<HTMLFormElement>) => {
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
    </Block>
  )
}

const ROLES: [Role, string][] = [['viewer', 'Viewer: reads everything'], ['analyst', 'Analyst: scans and accepts risks'], ['admin', 'Administrator: also users and accounts']]

function Users({ me }: { me: Me }) {
  const users = useApi<User[]>('/users')
  const { run, feedback } = useAction()
  const change = (u: User, body: object, text: string) => run(() => api(`/users/${u.id}`, { method: 'PATCH', body }), text)
  return (
    <>
      <Block title="Users">
        {feedback}
        <Load from={users} rows={3}>{(all) => (
          <div className="scroll"><table><thead><tr><th>Username</th><th>Role</th><th>Added</th><th>State</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>
            {all.map((u) => <tr key={u.id}><td><b>{u.username}</b></td>
              <td>{u.username === me.username ? u.role : <select aria-label={`Role of ${u.username}`} value={u.role} onChange={(e) => change(u, { role: e.target.value }, `${u.username} is now ${e.target.value}.`)}>{ROLES.map(([r]) => <option key={r}>{r}</option>)}</select>}</td>
              <td className="nowrap">{longDate(u.created_at)}</td><td><Status status={u.disabled ? 'disabled' : 'active'} /></td>
              <td>{u.username !== me.username && <button className="quiet" onClick={() => change(u, { disabled: !u.disabled }, `${u.username} is ${u.disabled ? 'enabled' : 'disabled'}.`)}>{u.disabled ? 'Enable' : 'Disable'}</button>}</td></tr>)}
          </tbody></table></div>
        )}</Load>
      </Block>
      <Block title="Add a user"><AddUser /></Block>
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
  const log = useApi<{ at: string; username: string; action: string; detail: string }[]>('/audit?limit=500')
  return (
    <Load from={log}>{(all) => all.length === 0 ? <Empty title="Nothing has happened yet" /> : <DataTable rows={all} id={(r) => `${r.at}${r.action}${r.detail}`} file="cloudshield-audit" caption={`The last ${all.length} entries`} cols={[
      { key: 'at', name: 'Time', sort: (r) => r.at, cell: (r) => <span className="nowrap">{longDate(r.at)}</span> }, { key: 'user', name: 'User', sort: (r) => r.username, cell: (r) => r.username },
      { key: 'action', name: 'Action', sort: (r) => r.action, cell: (r) => r.action.replaceAll('_', ' ') }, { key: 'detail', name: 'Detail', hide: 'sm', text: (r) => r.detail, cell: (r) => <span className="uid">{r.detail}</span> },
    ]} />}</Load>
  )
}
