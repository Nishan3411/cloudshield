import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { api, ApiError, whenSignedOut } from './api'
import { Context, type Shared, type Theme } from './context'
import { Inspector } from './inspector'
import { carry, navigate, parseSel, PROVIDERS, refreshAll, setParams, shortDate, tail, useApi, useCloud, useRoute, useStored, useVersion } from './lib'
import { Icon, Logo, NAV, PAGES } from './nav'
import { Palette } from './palette'
import type { ExceptionRow, Me, PlanInfo, Scan } from './types'
import { Close, ErrorNote, Field, Head, Link, Loading, type Density } from './ui'
import { Accounts } from './pages/Accounts'
import { AttackPaths } from './pages/AttackPaths'
import { Changes } from './pages/Changes'
import { Compliance } from './pages/Compliance'
import { Findings } from './pages/Findings'
import { GraphPage } from './pages/Graph'
import { Identities } from './pages/Identities'
import { Integrations } from './pages/Integrations'
import { Inventory } from './pages/Inventory'
import { OverviewPage } from './pages/Overview'
import { Policies } from './pages/Policies'
import { Remediation } from './pages/Remediation'
import { Reports } from './pages/Reports'
import { Settings } from './pages/Settings'
import { Storage } from './pages/Storage'
import { Terraform } from './pages/Terraform'

const VIEWS: Record<string, () => ReactNode> = {
  '/': OverviewPage, '/findings': Findings, '/remediation': Remediation, '/compliance': Compliance, '/graph': GraphPage, '/inventory': Inventory, '/paths': AttackPaths, '/identities': Identities,
  '/storage': Storage, '/accounts': Accounts, '/terraform': Terraform, '/policies': Policies, '/history': Changes, '/reports': Reports, '/integrations': Integrations, '/settings': Settings,
}

/** Addresses of the first version keep working. */
function useOldAddresses() {
  const { href } = useRoute()
  useEffect(() => {
    const url = new URL(href, location.origin), q = url.searchParams
    if (url.pathname === '/map') navigate('/graph' + url.search, true)
    else if (url.pathname === '/exceptions') navigate('/policies?tab=exceptions', true)
    else if (url.pathname === '/findings' && q.has('id')) { q.set('sel', `f:${q.get('id')}`); q.delete('id'); navigate(url.pathname + url.search, true) }
    else if (url.pathname === '/inventory' && q.has('uid')) { q.set('sel', `r:${q.get('account')}:${q.get('uid')}`); q.delete('uid'); q.delete('account'); navigate(url.pathname + url.search, true) }
  }, [href])
}

export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined), [error, setError] = useState<string>()
  const load = useCallback(() => { setError(undefined); api<Me>('/me').then(setMe, (e: ApiError) => (e.status === 401 ? setMe(null) : setError(e.message))) }, [])
  useEffect(() => { whenSignedOut(() => setMe(null)); load() }, [load])
  const [theme, setTheme] = useStored<Theme>('theme', matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
  useEffect(() => { document.documentElement.dataset.theme = theme }, [theme])
  if (error) return <main className="alone"><ErrorNote retry={load}>{error}</ErrorNote></main>
  if (me === undefined) return <main className="alone"><Loading rows={4} /></main>
  return me ? <Shell me={me} theme={theme} setTheme={setTheme} signedOut={() => setMe(null)} /> : <Login done={load} />
}

function Login({ done }: { done: () => void }) {
  const [error, setError] = useState<string>(), [busy, setBusy] = useState(false)
  useEffect(() => { document.title = 'Sign in | CloudShield' }, [])
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    setBusy(true); setError(undefined)
    try { await api('/auth/login', { body: { username: form.get('username'), password: form.get('password') } }); done() } catch (problem) { setError((problem as Error).message); setBusy(false) }
  }
  return (
    <main className="login">
      <form onSubmit={submit}>
        <p className="brand"><Logo size={34} />CloudShield</p>
        <h1>Sign in</h1>
        <Field label="Username">{(p) => <input {...p} name="username" autoComplete="username" required autoFocus />}</Field>
        <Field label="Password" hint="On first start the password is printed in the terminal.">{(p) => <input {...p} name="password" type="password" autoComplete="current-password" required />}</Field>
        {error && <ErrorNote>{error}</ErrorNote>}
        <button className="primary" disabled={busy}>{busy ? 'Signing in' : 'Sign in'}</button>
      </form>
      <Stairs />
    </main>
  )
}

/** The idea in one picture: every layer is one step down, and one line runs through all of them. */
function Stairs() {
  const names = ['Internet', 'Network', 'Compute', 'Identity', 'Data'], C = 0.866, S = 78, p = (x: number, y: number, z: number) => `${((x - y) * C * S).toFixed(1)} ${(((x + y) * 0.5 - z) * S).toFixed(1)}`
  return (
    <svg className="iso stairs" viewBox="-330 -130 830 640" aria-hidden="true">
      {names.map((n, i) => { const a = i * 1.3, b = a + 1.3, z = (4 - i) * 0.55; return (
        <g key={n} className={`slab ${n.toLowerCase()}`}>
          <path className="wl" d={`M${p(a, 4, -0.7)}L${p(b, 4, -0.7)}L${p(b, 4, z)}L${p(a, 4, z)}Z`} /><path className="wr" d={`M${p(b, 0, -0.7)}L${p(b, 4, -0.7)}L${p(b, 4, z)}L${p(b, 0, z)}Z`} /><path className="floor" d={`M${p(a, 0, z)}L${p(b, 0, z)}L${p(b, 4, z)}L${p(a, 4, z)}Z`} />
          <text className="engraved" transform={`matrix(${C} 0.5 0 1 ${p(a + 0.12, 4, z - 0.34)})`}>{n}</text>
        </g>
      ) })}
      <path className="lane hot" fill="none" d={`M${p(0.65, 2, 2.2)}${names.slice(1).map((_, i) => `L${p((i + 1) * 1.3, 2, (4 - i) * 0.55)}L${p((i + 1) * 1.3, 2, (3 - i) * 0.55)}`).join('')}L${p(5.85, 2, 0)}`} />
    </svg>
  )
}

function useScan(say: Shared['say']) {
  const [running, setRunning] = useState(false), version = useVersion(), was = useRef(false)
  useEffect(() => {
    let stop = false, timer = 0
    const poll = async () => {
      try {
        const { running: now, items } = await api<{ running: boolean; items: Scan[] }>('/scans?limit=2')
        if (stop) return
        setRunning(now)
        if (was.current && !now) {
          const [scan, before] = items, d = scan?.score != null && before?.score != null ? scan.score - before.score : 0
          was.current = false
          say(!scan ? 'The scan has ended.' : scan.status === 'failed' ? `The scan failed. ${scan.error ?? ''}` : `Scan ${scan.id} is done. Score ${scan.score}${Math.abs(d) > 0.04 ? `, ${d > 0 ? 'up' : 'down'} ${Math.abs(d).toFixed(1)}` : ', unchanged'}.`)
          refreshAll()
          return
        }
        was.current = now
        if (now) timer = window.setTimeout(poll, 500)
      } catch { /* the page itself reports connection problems */ }
    }
    void poll()
    return () => { stop = true; clearTimeout(timer) }
  }, [version, say])
  const start = useCallback(async () => {
    try { await api('/scans', { method: 'POST' }); was.current = true; setRunning(true); refreshAll() } catch (e) { say((e as Error).message) }
  }, [say])
  return [running, start] as const
}

interface Toast { id: number; text: string; undo?: () => Promise<unknown>; bad?: boolean }
let count = 0
const NONE: string[] = []

function Shell({ me, theme, setTheme, signedOut }: { me: Me; theme: Theme; setTheme: (t: Theme) => void; signedOut: () => void }) {
  useOldAddresses()
  const { path, params } = useRoute(), cloud = useCloud()
  const [menu, setMenu] = useState(false), [narrow, setNarrow] = useStored('narrow', false), [palette, setPalette] = useState(false), [toasts, setToasts] = useState<Toast[]>([])
  const [density, setDensity] = useStored<Density>('density', 'comfortable'), [plan, setPlan] = useStored<string[]>('plan', NONE)
  const push = useCallback((t: Omit<Toast, 'id'>) => { const id = ++count; setToasts((l) => [...l.slice(-2), { ...t, id }]); setTimeout(() => setToasts((l) => l.filter((x) => x.id !== id)), t.undo || t.bad ? 9000 : 5000) }, [])
  const say = useCallback<Shared['say']>((text, undo) => push({ text, undo }), [push]), fail = useCallback((e: unknown) => push({ text: (e as Error).message, bad: true }), [push])
  const [scanning, scan] = useScan(say)
  const shared = useMemo<Shared>(() => ({ me, theme, setTheme, density, setDensity, scan, scanning, say, fail, plan, setPlan }), [me, theme, setTheme, density, setDensity, scan, scanning, say, fail, plan, setPlan])
  const base = '/' + (path.split('/')[1] ?? ''), page = PAGES.find((p) => p.to === base), group = NAV.find((g) => g.pages.some((p) => p.to === base)), View = VIEWS[base], sel = parseSel(params.get('sel'))
  useEffect(() => { setMenu(false); window.scrollTo(0, 0) }, [base])
  useEffect(() => { document.documentElement.dataset.density = density }, [density])
  useEffect(() => {
    const keys = (e: KeyboardEvent) => {
      const typing = (e.target as HTMLElement).closest('input, textarea, select, [contenteditable]')
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setPalette((p) => !p) }
      else if (e.key === '/' && !typing) { e.preventDefault(); setPalette(true) }
      else if (e.key === 'Escape') setMenu(false)
    }
    addEventListener('keydown', keys)
    return () => removeEventListener('keydown', keys)
  }, [])
  const logout = async () => { await api('/auth/logout', { method: 'POST' }).catch(() => {}); signedOut() }
  return (
    <Context.Provider value={shared}>
      <div className={narrow ? 'app narrow' : 'app'}>
        <a className="skip" href="#content">Skip to content</a>
        <aside className={menu ? 'side open' : 'side'}>
          <div className="side-top">
            <Link to="/" className="brand" aria-label="CloudShield, overview"><Logo /><span>CloudShield</span></Link>
            <button className="menu" aria-expanded={menu} aria-controls="nav" onClick={() => setMenu(!menu)}>{menu ? 'Close' : 'Menu'}</button>
          </div>
          <nav id="nav" aria-label="Main">
            {NAV.map((g) => <div key={g.heading}><h2>{g.heading}</h2>{g.pages.map((p) => <Link key={p.to} to={p.to} aria-current={base === p.to ? 'page' : undefined} title={narrow ? p.name : undefined}><Icon name={p.icon} /><span>{p.name}</span>{p.to === '/remediation' && plan.length > 0 && <em aria-label={`${plan.length} chosen`}>{plan.length}</em>}</Link>)}</div>)}
          </nav>
          <div className="side-foot"><p><b>{me.username}</b><span>{me.role}</span></p><button className="quiet" onClick={logout}>Sign out</button><button className="fold icon-button" onClick={() => setNarrow(!narrow)} aria-label={narrow ? 'Widen the navigation' : 'Narrow the navigation'} title={narrow ? 'Widen' : 'Narrow'}><svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><path d={narrow ? 'M6 3l5 5-5 5M2.500 3v10' : 'M10 3L5 8l5 5M13.500 3v10'} /></svg></button></div>
        </aside>
        <div className="main">
          <div className="top">
            <nav className="crumbs" aria-label="Where you are"><ol><li>{group?.heading ?? 'CloudShield'}</li><li>{sel ? <Link to={base} onClick={() => setParams({ sel: undefined })}>{page?.name ?? 'Not found'}</Link> : <span aria-current="page">{page?.name ?? 'Not found'}</span>}</li>{sel && <li className="crumb-sel"><span>{sel.t === 'r' ? tail(sel.uid) : sel.t === 'c' ? sel.id : 'finding'}</span></li>}</ol></nav>
            <div className="clouds" role="group" aria-label="Show">{[['', 'All clouds'], ...Object.entries(PROVIDERS)].map(([k, name]) => <button key={k} aria-pressed={cloud === k} onClick={() => setParams({ cloud: k || undefined, page: undefined })}>{name}</button>)}</div>
            <button className="find" aria-label="Search" onClick={() => setPalette(true)}><svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><circle cx="7" cy="7" r="4.500" /><path d="M10.500 10.500 14 14" /></svg><span>Search</span><kbd aria-hidden="true">{navigator.platform.startsWith('Mac') ? '⌘K' : 'Ctrl K'}</kbd></button>
            <Bell />
            {me.role !== 'viewer' && <button className="primary scan" onClick={scan} disabled={scanning}>{scanning ? 'Scanning' : 'Run scan'}</button>}
          </div>
          <main id="content" tabIndex={-1}>
            {View ? <View key={base} /> : <><Head title="There is no such page" /><p><Link to="/">Go to the overview</Link></p></>}
            {me.demo && <p className="demo-label">{me.demo_label}</p>}
          </main>
        </div>
        <Inspector />
        <div className="toasts" role="status">{toasts.map((t) => <p key={t.id} className={t.bad ? 'toast bad' : 'toast'}><span>{t.text}</span>{t.undo && <button onClick={() => { setToasts((l) => l.filter((x) => x.id !== t.id)); t.undo!().then(() => say('Undone.'), fail) }}>Undo</button>}<Close onClick={() => setToasts((l) => l.filter((x) => x.id !== t.id))} label="Dismiss" /></p>)}</div>
        {palette && <Palette onClose={() => setPalette(false)} />}
      </div>
    </Context.Provider>
  )
}

/** Things that wait for somebody: exceptions about to end, simulated fixes nobody has scanned, problems with an account. */
function Bell() {
  const [open, setOpen] = useState(false), box = useRef<HTMLDivElement>(null)
  const exceptions = useApi<ExceptionRow[]>('/exceptions'), plan = useApi<PlanInfo>('/plan'), scans = useApi<{ items: Scan[] }>('/scans?limit=1')
  const soon = (exceptions.data ?? []).filter((e) => e.status === 'active' && Date.parse(e.expires_at) - Date.now() < 14 * 864e5), waiting = (plan.data?.in_place ?? []).filter((f) => !f.scanned), last = scans.data?.items[0]
  const notes = [
    ...(waiting.length ? [{ key: 'w', to: '/remediation', text: `${waiting.length} simulated ${waiting.length === 1 ? 'fix is' : 'fixes are'} in place. Run a scan to see the effect.` }] : []),
    ...soon.map((e) => ({ key: `e${e.id}`, to: '/policies?tab=exceptions', text: `The exception for “${e.title}” ends on ${shortDate(e.expires_at)}.` })),
    ...(last?.status === 'partial' ? [{ key: 'p', to: '/accounts', text: 'The last scan could not read everything.' }] : []),
    ...(last && last.finding_changes && last.finding_changes.opened + last.finding_changes.reopened > 0 ? [{ key: 'n', to: `/history?scan=${last.id}`, text: `The last scan found ${last.finding_changes.opened + last.finding_changes.reopened} new problems.` }] : []),
  ]
  useEffect(() => {
    if (!open) return
    const away = (e: Event) => { if (!box.current?.contains(e.target as Node)) setOpen(false) }, keys = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); box.current?.querySelector('button')?.focus() } }
    addEventListener('pointerdown', away); addEventListener('keydown', keys)
    return () => { removeEventListener('pointerdown', away); removeEventListener('keydown', keys) }
  }, [open])
  return (
    <div className="bell" ref={box}>
      <button className="icon-button" aria-expanded={open} aria-label={`Notices, ${notes.length}`} onClick={() => setOpen(!open)}><svg viewBox="0 0 20 20" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"><path d="M4 14.500h12l-1.500-2.500V8.500a4.500 4.500 0 0 0-9 0V12ZM8.500 17h3" /></svg>{notes.length > 0 && <i />}</button>
      {open && <div className="bell-pop"><h2>Notices</h2>{notes.length ? <ul>{notes.map((n) => <li key={n.key}><a href={carry(n.to)} onClick={(e) => { e.preventDefault(); setOpen(false); navigate(carry(n.to)) }}>{n.text}</a></li>)}</ul> : <p className="muted">Nothing is waiting for you.</p>}</div>}
    </div>
  )
}
