import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { api, ApiError, whenSignedOut } from './api'
import { refreshAll, useRoute, useVersion } from './lib'
import type { Me, Scan } from './types'
import { Empty, ErrorNote, Field, Link, Loading } from './ui'
import { AttackPaths } from './pages/AttackPaths'
import { Compliance } from './pages/Compliance'
import { Exceptions } from './pages/Exceptions'
import { Findings } from './pages/Findings'
import { Identities } from './pages/Identities'
import { Inventory } from './pages/Inventory'
import { ArchitectureMap } from './pages/Map'
import { OverviewPage } from './pages/Overview'
import { Settings } from './pages/Settings'
import { Storage } from './pages/Storage'
import { Terraform } from './pages/Terraform'

const NAV: { heading: string; items: [string, string, (me: Me) => ReactNode][] }[] = [
  { heading: 'Posture', items: [['/', 'Overview', () => <OverviewPage />], ['/findings', 'Findings', (me) => <Findings me={me} />], ['/compliance', 'Compliance', () => <Compliance />], ['/exceptions', 'Exceptions', (me) => <Exceptions me={me} />]] },
  { heading: 'Environment', items: [['/map', 'Architecture map', () => <ArchitectureMap />], ['/paths', 'Attack paths', () => <AttackPaths />], ['/identities', 'Identities', () => <Identities />], ['/storage', 'Storage', () => <Storage />], ['/inventory', 'Inventory', () => <Inventory />]] },
  { heading: 'Before deployment', items: [['/terraform', 'Terraform check', (me) => <Terraform me={me} />]] },
]

const Logo = () => <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true"><path d="M3 9h26M3 16h26M3 23h26" className="strata" /><path d="M3 9h9l8 14h9" className="cut" /><circle cx="29" cy="23" r="2.6" className="end" /></svg>

export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const [error, setError] = useState<string>()
  const load = useCallback(() => {
    setError(undefined)
    api<Me>('/me').then(setMe, (e: ApiError) => (e.status === 401 ? setMe(null) : setError(e.message)))
  }, [])
  useEffect(() => { whenSignedOut(() => setMe(null)); load() }, [load])
  if (error) return <main className="alone"><ErrorNote retry={load}>{error}</ErrorNote></main>
  if (me === undefined) return <main className="alone"><Loading rows={4} /></main>
  return me ? <Shell me={me} signedOut={() => setMe(null)} /> : <Login done={load} />
}

function Login({ done }: { done: () => void }) {
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  useEffect(() => { document.title = 'Sign in | CloudShield' }, [])
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    setBusy(true)
    setError(undefined)
    try {
      await api('/auth/login', { body: { username: form.get('username'), password: form.get('password') } })
      done()
    } catch (problem) {
      setError((problem as Error).message)
      setBusy(false)
    }
  }
  return (
    <main className="login">
      <form onSubmit={submit}>
        <div className="brand"><Logo />CloudShield</div>
        <h1>Sign in</h1>
        <Field label="Username">{(p) => <input {...p} name="username" autoComplete="username" required autoFocus />}</Field>
        <Field label="Password" hint="On first start the password is printed in the terminal.">{(p) => <input {...p} name="password" type="password" autoComplete="current-password" required />}</Field>
        {error && <ErrorNote>{error}</ErrorNote>}
        <button className="primary" disabled={busy}>{busy ? 'Signing in' : 'Sign in'}</button>
      </form>
      <LoginArt />
    </main>
  )
}

/** The idea of the product in one picture: a line that cuts through every layer. */
function LoginArt() {
  const layers = ['Internet', 'Network', 'Compute', 'Identity', 'Data']
  return (
    <svg className="login-art" viewBox="0 0 520 600" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      {layers.map((name, i) => <g key={name}><rect x="0" y={i * 120} width="520" height="120" className={`band b${i}`} /><text x="28" y={i * 120 + 30}>{name}</text></g>)}
      <path d="M150 66v84q0 34 34 34h60q34 0 34 34v72q0 34 34 34h20q34 0 34 34v112q0 34 34 34h40" className="art-line" />
      {[[150, 66], [278, 218], [312, 324], [366, 424], [440, 504]].map(([x, y], i) => <circle key={i} cx={x} cy={y} r={i === 4 ? 13 : 8} className={i === 4 ? 'art-target' : 'art-stop'} />)}
    </svg>
  )
}

function useScan() {
  const [running, setRunning] = useState(false)
  const [message, setMessage] = useState<string>()
  const version = useVersion()
  const was = useRef(false)
  useEffect(() => {
    let stop = false
    let timer = 0
    const poll = async () => {
      try {
        const { running: now, items } = await api<{ running: boolean; items: Scan[] }>('/scans?limit=1')
        if (stop) return
        setRunning(now)
        if (was.current && !now) {
          const scan = items[0]
          setMessage(!scan ? undefined : scan.status === 'failed' ? `The scan failed. ${scan.error ?? ''}` : `Scan ${scan.id} finished. Score ${scan.score}.`)
          was.current = false
          refreshAll()
          return
        }
        was.current = now
        if (now) timer = window.setTimeout(poll, 700)
      } catch { /* the page itself reports connection problems */ }
    }
    void poll()
    return () => { stop = true; clearTimeout(timer) }
  }, [version])
  const start = async () => {
    setMessage(undefined)
    try {
      await api('/scans', { method: 'POST' })
      was.current = true
      setRunning(true)
      refreshAll()
    } catch (e) {
      setMessage((e as Error).message)
    }
  }
  return { running, message, start }
}

function useTheme() {
  const [theme, setTheme] = useState(() => localStorage.getItem('theme') ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'))
  useEffect(() => { document.documentElement.dataset.theme = theme }, [theme])
  return [theme, () => { const next = theme === 'dark' ? 'light' : 'dark'; localStorage.setItem('theme', next); setTheme(next) }] as const
}

function Shell({ me, signedOut }: { me: Me; signedOut: () => void }) {
  const { path } = useRoute()
  const [menu, setMenu] = useState(false)
  const [theme, toggleTheme] = useTheme()
  const scan = useScan()
  const base = '/' + (path.split('/')[1] ?? '')
  const page = base === '/settings' ? <Settings me={me} /> : NAV.flatMap((g) => g.items).find(([to]) => to === base)?.[2](me)
  useEffect(() => { setMenu(false); window.scrollTo(0, 0) }, [base])
  const logout = async () => { await api('/auth/logout', { method: 'POST' }).catch(() => {}); signedOut() }
  return (
    <div className="shell">
      <a className="skip" href="#content">Skip to content</a>
      <aside className={menu ? 'side open' : 'side'}>
        <div className="side-top">
          <Link to="/" className="brand"><Logo />CloudShield</Link>
          <button className="menu" aria-expanded={menu} aria-controls="nav" onClick={() => setMenu(!menu)}>Menu</button>
        </div>
        <nav id="nav" aria-label="Main">
          {NAV.map((group) => (
            <div key={group.heading}>
              <h2>{group.heading}</h2>
              {group.items.map(([to, text]) => <Link key={to} to={to} aria-current={base === to ? 'page' : undefined}>{text}</Link>)}
            </div>
          ))}
          <div><h2>{me.username}</h2>
            <Link to="/settings" aria-current={base === '/settings' ? 'page' : undefined}>Settings</Link>
            <button onClick={toggleTheme}>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</button>
            <button onClick={logout}>Sign out</button>
          </div>
        </nav>
      </aside>
      <div className="main">
        <div className="bar">
          {me.demo ? <span className="demo-label"><b>Demo</b> {me.demo_label?.replace('Demonstration data. ', '')}</span> : <span />}
          <span className="scan-state" role="status">{scan.running ? 'Scan running' : scan.message}</span>
          {me.role !== 'viewer' && <button className="primary" onClick={scan.start} disabled={scan.running}>{scan.running ? 'Scanning' : 'Run scan'}</button>}
        </div>
        <main id="content" tabIndex={-1}>{page ?? <Empty title="There is no such page"><Link to="/">Go to the overview</Link></Empty>}</main>
      </div>
    </div>
  )
}
