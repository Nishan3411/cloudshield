import { useEffect, useState } from 'react'
import { api } from './api'
import { useVersion } from './lib'
import type { Preview } from './types'

/** Asks the scan engine what these fixes would change. Nothing is stored. The last answer stays while a new one loads. */
export function usePreview(findings: string[] | null) {
  const [state, setState] = useState<{ key?: string; data?: Preview; error?: string }>({}), version = useVersion()
  const key = findings && [...findings].sort().join(',')
  useEffect(() => {
    if (key === null) return
    const abort = new AbortController()
    api<Preview>('/plan/preview', { body: { findings: key ? key.split(',') : [] }, signal: abort.signal })
      .then((data) => setState({ key, data }), (e: Error) => { if (e.name !== 'AbortError') setState((s) => ({ key, data: s.data, error: e.message })) })
    return () => abort.abort()
  }, [key, version])
  return { data: state.data, error: state.key === key ? state.error : undefined, loading: key !== null && state.key !== key }
}
