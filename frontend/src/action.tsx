import { useState } from 'react'
import { refreshAll } from './lib'
import { ErrorNote } from './ui'

/** Runs a request and keeps its error message for the form. */
export function useAction() {
  const [error, setError] = useState<string>()
  const [done, setDone] = useState<string>()
  const run = async (work: () => Promise<unknown>, message?: string) => {
    setError(undefined)
    setDone(undefined)
    try { await work(); setDone(message); refreshAll(); return true } catch (e) { setError((e as Error).message); return false }
  }
  return { run, feedback: <>{error && <ErrorNote>{error}</ErrorNote>}{done && <p className="callout" role="status">{done}</p>}</> }
}
