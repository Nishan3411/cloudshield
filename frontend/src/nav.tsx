import type { ReactNode } from 'react'

/** Line drawings on the same grid as the model. */
const ICONS: Record<string, ReactNode> = {
  overview: <path d="M10 2.500 17 6.500 10 10.500 3 6.500ZM3 10l7 4 7-4M3 13.500l7 4 7-4" />,
  findings: <path d="M10 2.500 17 10l-7 7.500L3 10ZM10 7v3.500M10 13v.2" />,
  remediation: <path d="M3 13.500 10 17.500l7-4V6.500L10 2.500 3 6.500ZM6.500 10l2.600 2.600L14 7.500" />,
  compliance: <path d="M4.500 3h11v14h-11ZM7.500 7h5M7.500 10h5M7.500 13h3" />,
  accounts: <path d="M10 2.500 14.500 5v4.500L10 12 5.500 9.500V5ZM5.500 5 10 7.500 14.500 5M10 7.500V12M2.500 13 10 17.500 17.500 13" />,
  inventory: <path d="M3 5h3v3H3ZM3 12h3v3H3ZM9 6.500h8M9 13.500h8" />,
  graph: <path d="M10 2.500a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM4.500 13a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM15.500 13a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM10 6.500v3.500M10 10l-4.200 3.500M10 10l4.200 3.500" />,
  paths: <path d="M3 4h4v5h6v7h4M14.500 13.500 17 16l-2.500 2.500" />,
  identities: <path d="M10 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM4 17c0-3.500 2.600-5.500 6-5.500s6 2 6 5.500" />,
  storage: <path d="M3.500 5.500c0-1.500 2.900-2.700 6.500-2.700s6.500 1.200 6.500 2.700-2.900 2.700-6.500 2.700-6.500-1.200-6.500-2.700ZM3.500 5.500 5 15.500c.3 1 2.400 1.700 5 1.700s4.700-.7 5-1.700l1.500-10" />,
  terraform: <path d="M7.500 5.500 3 10l4.500 4.500M12.500 5.500 17 10l-4.500 4.500M11 4 9 16" />,
  policies: <path d="M10 2.500 16.500 5v5c0 3.800-2.600 6.300-6.500 7.500C6.100 16.300 3.500 13.800 3.500 10V5ZM7 9.500l2.200 2.200L13 8" />,
  history: <path d="M3.200 10a6.800 6.800 0 1 0 2.300-5.100L3 7.200M3 3.500v3.700h3.700M10 6.500V10l2.800 1.800" />,
  reports: <path d="M5 2.500h7l3.500 3.500v11.500H5ZM12 2.500V6h3.500M7.500 14v-2.500M10 14V9.500M12.500 14v-3.500" />,
  integrations: <path d="M7 3v4M13 3v4M5 7h10v3.500c0 2.300-2 4-5 4s-5-1.700-5-4ZM10 14.500V18" />,
  settings: <path d="M3 5.500h8M15 5.500h2M13 3.500v4M3 14.500h2M9 14.500h8M7 12.500v4M3 10h14" />,
}
export const Icon = ({ name }: { name: string }) => <svg viewBox="0 0 20 20" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" aria-hidden="true">{ICONS[name]}</svg>

/** A shield seen from above and in front: the roof of the model, and two walls that come to a point. */
export const Logo = ({ size = 26 }: { size?: number }) => <svg className="logo" viewBox="0 0 32 32" width={size} height={size} aria-hidden="true"><path className="a" d="M16 2 29 9.500 16 17 3 9.500Z" /><path className="b" d="M3 11.700 15 18.600V30.500C7.700 27.200 3 22.300 3 16Z" /><path className="c" d="M29 11.700 17 18.600V30.500C24.300 27.200 29 22.300 29 16Z" /></svg>

export interface Page { to: string; name: string; icon: string; about: string }
export const NAV: { heading: string; pages: Page[] }[] = [
  { heading: 'Posture', pages: [
    { to: '/', name: 'Overview', icon: 'overview', about: 'Score, routes to data and what to fix first' },
    { to: '/findings', name: 'Findings', icon: 'findings', about: 'Every failed check, with evidence and fix' },
    { to: '/remediation', name: 'Remediation', icon: 'remediation', about: 'Plan fixes and preview what they change' },
    { to: '/compliance', name: 'Compliance', icon: 'compliance', about: 'Results by CIS control' },
  ] },
  { heading: 'Estate', pages: [
    { to: '/graph', name: 'Resource graph', icon: 'graph', about: 'The account as a model, a plan or a list' },
    { to: '/inventory', name: 'Inventory', icon: 'inventory', about: 'Every resource and its history' },
    { to: '/paths', name: 'Attack paths', icon: 'paths', about: 'Ways from the internet to sensitive data' },
    { to: '/identities', name: 'Identities', icon: 'identities', about: 'Who can reach what, and who can become administrator' },
    { to: '/storage', name: 'Storage', icon: 'storage', about: 'Which stores are public' },
    { to: '/accounts', name: 'Cloud accounts', icon: 'accounts', about: 'What is connected and how well it can be read' },
  ] },
  { heading: 'Prevention', pages: [
    { to: '/terraform', name: 'Terraform check', icon: 'terraform', about: 'The same checks before anything is deployed' },
    { to: '/policies', name: 'Policies', icon: 'policies', about: 'All checks, exceptions and escalation techniques' },
  ] },
  { heading: 'Record', pages: [
    { to: '/history', name: 'Changes', icon: 'history', about: 'What changed between scans' },
    { to: '/reports', name: 'Reports', icon: 'reports', about: 'Compliance report and data exports' },
    { to: '/integrations', name: 'Integrations', icon: 'integrations', about: 'SentinelX, CI and the API' },
    { to: '/settings', name: 'Settings', icon: 'settings', about: 'Preferences, password, users and audit log' },
  ] },
]
export const PAGES = NAV.flatMap((g) => g.pages)
