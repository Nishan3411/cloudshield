import { useEffect, useMemo, useRef, useState } from 'react'
import { query } from './api'
import { useApp, useCan } from './context'
import { carry, check, finding, navigate, openSel, resource, typeName, useApi, useDebounced } from './lib'
import { PAGES } from './nav'
import type { Finding, PolicyResult, ResourceRow } from './types'

interface Hit { group: string; name: string; about: string; run: () => void }

export function Palette({ onClose }: { onClose: () => void }) {
  const { theme, setTheme, scan, scanning, setPlan, plan } = useApp(), analyst = useCan('analyst')
  const [text, setText] = useState(''), [at, setAt] = useState(0), q = useDebounced(text.trim(), 120)
  const resources = useApi<{ items: ResourceRow[] }>(q ? '/resources' + query({ q, limit: 7 }) : null), findings = useApi<{ items: Finding[] }>('/findings?status=open&limit=500'), policies = useApi<PolicyResult[]>('/policies')
  const dialog = useRef<HTMLDialogElement>(null), list = useRef<HTMLUListElement>(null)
  useEffect(() => { const d = dialog.current; d?.showModal(); return () => d?.close() }, [])
  const hits = useMemo(() => {
    const words = q.toLowerCase().split(/\s+/).filter(Boolean), fits = (s: string) => words.every((w) => s.toLowerCase().includes(w)), out: Hit[] = []
    const add = (group: string, hits: Omit<Hit, 'group'>[], most: number) => out.push(...hits.filter((h) => fits(`${h.name} ${h.about}`)).slice(0, most).map((h) => ({ ...h, group })))
    add('Pages', PAGES.map((p) => ({ name: p.name, about: p.about, run: () => navigate(carry(p.to)) })), q ? 5 : 16)
    if (q) {
      out.push(...(resources.data?.items ?? []).map((r) => ({ group: 'Resources', name: r.name, about: `${typeName(r.type)}, ${r.region}`, run: () => openSel(resource(r.account, r.uid)) })))
      add('Findings', (findings.data?.items ?? []).map((f) => ({ name: f.title, about: `${f.name}, ${f.severity}, ${f.policy}`, run: () => openSel(finding(f.id)) })), 7)
      add('Checks', (policies.data ?? []).map((p) => ({ name: p.title, about: `${p.id}, ${p.severity}`, run: () => openSel(check(p.id)) })), 5)
    }
    add('Commands', [
      ...(analyst && !scanning ? [{ name: 'Run a scan', about: 'Reads every account again', run: scan }] : []),
      { name: theme === 'dark' ? 'Use the light theme' : 'Use the blueprint theme', about: 'Remembered in this browser', run: () => setTheme(theme === 'dark' ? 'light' : 'dark') },
      ...(plan.length ? [{ name: 'Empty the remediation plan', about: `${plan.length} chosen`, run: () => setPlan([]) }] : []),
    ], 5)
    return out
  }, [q, resources.data, findings.data, policies.data, theme, setTheme, scan, scanning, analyst, plan, setPlan])
  const here = Math.min(at, hits.length - 1)
  useEffect(() => { void list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' }) }, [here])
  const run = (h: Hit | undefined) => { if (h) { onClose(); h.run() } }
  return (
    <dialog ref={dialog} className="palette" aria-label="Search and commands" onCancel={onClose} onClick={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <input role="combobox" aria-expanded="true" aria-controls="hits" aria-activedescendant={hits.length ? `hit-${here}` : undefined} aria-label="Search resources, findings, checks and pages" placeholder="Search resources, findings, checks and pages" autoFocus value={text}
        onChange={(e) => { setText(e.target.value); setAt(0) }}
        onKeyDown={(e) => { const d = { ArrowDown: 1, ArrowUp: -1 }[e.key]; if (d && hits.length) { e.preventDefault(); setAt((here + d + hits.length) % hits.length) } else if (e.key === 'Enter') { e.preventDefault(); run(hits[here]) } }} />
      <ul id="hits" role="listbox" aria-label="Results" ref={list}>
        {hits.map((h, i) => <li key={h.group + h.name + h.about} id={`hit-${i}`} role="option" aria-selected={i === here} onPointerMove={() => setAt(i)} onClick={() => run(h)}>{h.group !== hits[i - 1]?.group && <small className="hit-group">{h.group}</small>}<b>{h.name}</b><span>{h.about}</span></li>)}
      </ul>
      {hits.length === 0 && <p className="muted no-hit" role="status">Nothing matches “{q}”.</p>}
    </dialog>
  )
}
