import { createContext, useContext } from 'react'
import type { Density } from './ui'
import type { Me, Role } from './types'

export type Theme = 'light' | 'dark'
export interface Shared {
  me: Me; theme: Theme; setTheme: (t: Theme) => void; density: Density; setDensity: (d: Density) => void
  scan: () => void; scanning: boolean
  /** A short message at the bottom. With an undo function it stays longer. */
  say: (text: string, undo?: () => Promise<unknown>) => void
  fail: (error: unknown) => void
  /** Findings chosen for the remediation plan. Kept in this browser. */
  plan: string[]; setPlan: (ids: string[]) => void
}
export const Context = createContext<Shared | null>(null)
export function useApp(): Shared { const v = useContext(Context); if (!v) throw new Error('outside the application'); return v }
const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 }
/** The server decides. This only hides controls that would be refused. */
export const useCan = (role: Role) => RANK[useApp().me.role] >= RANK[role]
