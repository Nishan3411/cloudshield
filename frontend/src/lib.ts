import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { api } from './api'

export { controls, PROVIDERS, show, typeName } from './names'

// --- routing: the History API is all this app needs --------------------------------------------------------

const listeners = new Set<() => void>()
const notify = () => listeners.forEach((fn) => fn())
window.addEventListener('popstate', notify)

export function navigate(to: string, replace = false) {
  if (to === location.pathname + location.search) return
  history[replace ? 'replaceState' : 'pushState'](null, '', to)
  notify()
}

export function useRoute() {
  const href = useSyncExternalStore((fn) => { listeners.add(fn); return () => listeners.delete(fn) }, () => location.pathname + location.search)
  const url = new URL(href, location.origin)
  return { path: url.pathname, params: url.searchParams, href }
}

/** Changes query parameters in place, so filters survive reload and sharing. */
export function setParams(changes: Record<string, string | undefined>) {
  const url = new URL(location.href)
  for (const [key, value] of Object.entries(changes)) value ? url.searchParams.set(key, value) : url.searchParams.delete(key)
  navigate(url.pathname + url.search, true)
}

/** The cloud filter and the opened item stay when you move to another page. */
const CARRIED = ['cloud', 'sel']
export function carry(to: string): string {
  const url = new URL(to, location.origin), now = new URLSearchParams(location.search)
  for (const key of CARRIED) { const value = now.get(key); if (value && !url.searchParams.has(key)) url.searchParams.set(key, value) }
  return url.pathname + url.search
}
export const useCloud = () => useRoute().params.get('cloud') ?? ''

// --- what is open in the inspector -------------------------------------------------------------------------

export type Sel = { t: 'r'; account: string; uid: string } | { t: 'f' | 'c'; id: string }
export const selText = (s: Sel) => (s.t === 'r' ? `r:${s.account}:${s.uid}` : `${s.t}:${s.id}`)
export function parseSel(text: string | null): Sel | null {
  if (!text) return null
  const [t, ...rest] = text.split(':')
  if (t === 'r' && rest.length > 1) return { t, account: rest[0]!, uid: rest.slice(1).join(':') }
  if ((t === 'f' || t === 'c') && rest.length) return { t, id: rest.join(':') }
  return null
}
export const useSel = () => parseSel(useRoute().params.get('sel'))
export const openSel = (s: Sel | null) => setParams({ sel: s ? selText(s) : undefined })
export const resource = (account: number | string, uid: string): Sel => ({ t: 'r', account: String(account), uid })
export const finding = (id: string): Sel => ({ t: 'f', id })
export const check = (id: string): Sel => ({ t: 'c', id })

/** A preference that this browser remembers. */
export function useStored<T>(key: string, initial: T): [T, (value: T) => void] {
  const [value, setValue] = useState<T>(() => { try { const raw = localStorage.getItem(`cs-${key}`); return raw === null ? initial : (JSON.parse(raw) as T) } catch { return initial } })
  return [value, useCallback((next: T) => { setValue(next); try { localStorage.setItem(`cs-${key}`, JSON.stringify(next)) } catch { /* private mode: it lasts until the page closes */ } }, [key])]
}

// --- files -------------------------------------------------------------------------------------------------

export function save(name: string, body: string, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([body], { type })), a = document.createElement('a')
  a.href = url; a.download = name; a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
/** A leading apostrophe keeps spreadsheets from running a cell as a formula. */
const cell = (v: unknown) => { const s = String(v ?? ''); return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replaceAll('"', '""')}"` }
export const toCsv = (head: string[], rows: unknown[][]) => [head, ...rows].map((r) => r.map(cell).join(',')).join('\r\n')

// --- loading data ------------------------------------------------------------------------------------------

export interface Loaded<T> { data: T | undefined; error: string | undefined; loading: boolean; reload: () => void }

let version = 0
const versionListeners = new Set<() => void>()
/** Call after something changed on the server: every mounted view loads again. */
export const refreshAll = () => { version++; versionListeners.forEach((fn) => fn()) }
export const useVersion = () => useSyncExternalStore((fn) => { versionListeners.add(fn); return () => versionListeners.delete(fn) }, () => version)

export function useApi<T>(path: string | null): Loaded<T> {
  const [state, setState] = useState<{ path: string | null; data?: T; error?: string }>({ path: null })
  const [attempt, setAttempt] = useState(0)
  const current = useVersion()
  useEffect(() => {
    if (path === null) return
    const abort = new AbortController()
    api<T>(path, { signal: abort.signal })
      .then((data) => setState({ path, data }))
      .catch((e: Error) => { if (e.name !== 'AbortError') setState({ path, error: e.message }) })
    return () => abort.abort()
  }, [path, attempt, current])
  const reload = useCallback(() => setAttempt((n) => n + 1), [])
  const fresh = state.path === path
  // While a filter changes, the previous rows stay on screen instead of flashing a placeholder.
  const sameEndpoint = state.path?.split('?')[0] === path?.split('?')[0]
  return { data: sameEndpoint ? state.data : undefined, error: fresh ? state.error : undefined, loading: path !== null && !fresh, reload }
}

export function useDebounced<T>(value: T, ms = 200): T {
  const [settled, setSettled] = useState(value)
  useEffect(() => { const t = setTimeout(() => setSettled(value), ms); return () => clearTimeout(t) }, [value, ms])
  return settled
}

export function useWidth<E extends HTMLElement>() {
  const ref = useRef<E>(null)
  const [width, setWidth] = useState(0)
  useEffect(() => {
    if (!ref.current) return
    const observer = new ResizeObserver(([entry]) => setWidth(entry?.contentRect.width ?? 0))
    observer.observe(ref.current)
    return () => observer.disconnect()
  }, [])
  return [ref, width] as const
}

// --- words and numbers -------------------------------------------------------------------------------------

export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' })
const full = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
export const shortDate = (iso: string) => day.format(new Date(iso))
export const longDate = (iso: string) => full.format(new Date(iso))

export function ago(iso: string): string {
  const minutes = Math.round((Date.now() - Date.parse(iso)) / 60000)
  if (minutes < 1) return 'just now'
  if (minutes < 60) return `${minutes} min ago`
  if (minutes < 60 * 36) return `${Math.round(minutes / 60)} h ago`
  return `${Math.round(minutes / 1440)} days ago`
}

export const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

/** The readable end of an ARN or resource ID. */
export const tail = (uid: string) => uid.split('/').at(-1)!.split(':').at(-1)!

