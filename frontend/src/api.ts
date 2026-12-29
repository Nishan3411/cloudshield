export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

let onSignedOut = () => {}
export const whenSignedOut = (fn: () => void) => { onSignedOut = fn }

function explain(status: number, body: unknown): string {
  const detail = (body as { detail?: unknown } | null)?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    // FastAPI lists validation problems as {loc, msg}.
    return detail.map((d: { loc?: unknown[]; msg?: string }) => `${String(d.loc?.at(-1) ?? 'input')}: ${d.msg ?? 'invalid'}`).join('. ')
  }
  return `The server answered with status ${status}.`
}

export async function api<T>(path: string, options: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  const method = options.method ?? (options.body === undefined ? 'GET' : 'POST')
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      signal: options.signal,
      headers: { 'X-CloudShield': '1', ...(options.body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    })
  } catch (error) {
    if ((error as Error).name === 'AbortError') throw error
    throw new ApiError(0, 'CloudShield does not answer. Check that the server is running.')
  }
  const body: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith('/auth/')) onSignedOut()
    throw new ApiError(response.status, explain(response.status, body))
  }
  return body as T
}

export function query(params: Record<string, string | number | boolean | undefined>): string {
  const q = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== '' && value !== false) q.set(key, String(value))
  const text = q.toString()
  return text ? `?${text}` : ''
}
