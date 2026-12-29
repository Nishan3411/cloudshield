import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { api } from './api'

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
  return { path: url.pathname, params: url.searchParams }
}

/** Changes query parameters in place, so filters survive reload and sharing. */
export function setParams(changes: Record<string, string | undefined>) {
  const url = new URL(location.href)
  for (const [key, value] of Object.entries(changes)) value ? url.searchParams.set(key, value) : url.searchParams.delete(key)
  navigate(url.pathname + url.search, true)
}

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

const TYPES: Record<string, string> = {
  'aws.account': 'AWS account', 'aws.s3.bucket': 'S3 bucket', 'aws.rds.instance': 'RDS database', 'aws.ec2.instance': 'EC2 instance', 'aws.ec2.volume': 'EBS volume', 'aws.ec2.vpc': 'VPC', 'aws.ec2.subnet': 'Subnet',
  'aws.ec2.security_group': 'Security group', 'aws.ec2.region_settings': 'EC2 region settings', 'aws.iam.user': 'IAM user', 'aws.iam.role': 'IAM role', 'aws.iam.group': 'IAM group', 'aws.iam.policy': 'IAM policy', 'aws.kms.key': 'KMS key',
  'aws.lambda.function': 'Lambda function', 'aws.secretsmanager.secret': 'Secret', 'aws.cloudtrail.trail': 'CloudTrail trail', 'azure.storage.account': 'Storage account', 'azure.network.nsg': 'Network security group',
  'azure.compute.vm': 'Virtual machine', 'azure.sql.server': 'SQL server', 'azure.keyvault.vault': 'Key vault', 'azure.identity.principal': 'Azure identity', 'azure.authorization.role_definition': 'Azure role',
  'azure.authorization.role_assignment': 'Role assignment', 'gcp.storage.bucket': 'Cloud Storage bucket', 'gcp.compute.instance': 'Compute instance', 'gcp.compute.firewall': 'Firewall rule', 'gcp.compute.network': 'VPC network',
  'gcp.sql.instance': 'Cloud SQL instance', 'gcp.kms.key': 'Cloud KMS key', 'gcp.iam.service_account': 'Service account', internet: 'Internet', admin: 'Full control',
}
export const typeName = (type: string) => TYPES[type] ?? type.split('.').slice(1).join(' ').replaceAll('_', ' ')
export const PROVIDERS: Record<string, string> = { aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud' }

/** The readable end of an ARN or resource ID. */
export const tail = (uid: string) => uid.split('/').at(-1)!.split(':').at(-1)!

export function show(value: unknown): string {
  if (value === undefined) return 'not set'
  if (value === null) return 'none'
  if (typeof value === 'object' && '$unknown' in value) return `not readable (${String(value.$unknown)})`
  return typeof value === 'string' ? value : JSON.stringify(value)
}

const FRAMEWORKS: Record<string, string> = { cis_aws_3_0: 'CIS AWS 3.0', cis_azure_2_0: 'CIS Azure 2.0', cis_gcp_2_0: 'CIS GCP 2.0' }
export const controls = (frameworks: Record<string, string[]> | null | undefined) => Object.entries(frameworks ?? {}).map(([f, c]) => `${FRAMEWORKS[f] ?? f} ${c.join(', ')}`).join('; ')
