import { show } from './names'
import type { Rule } from './types'

export const OPERATORS: Record<string, string> = { eq: '', ne: 'not', gt: 'more than', gte: 'at least', lt: 'less than', lte: 'at most', in: 'one of', not_in: 'none of', contains: 'contains', not_contains: 'must not contain' }

/** The rule of a check in words. The words follow the policy language one to one. */
export function RuleTree({ rule }: { rule: Rule }) {
  if ('all' in rule && Array.isArray(rule.all)) return <div className="rule"><b>All of these</b><ul>{(rule.all as Rule[]).map((r, i) => <li key={i}><RuleTree rule={r} /></li>)}</ul></div>
  if ('any' in rule && Array.isArray(rule.any)) return <div className="rule"><b>At least one of these</b><ul>{(rule.any as Rule[]).map((r, i) => <li key={i}><RuleTree rule={r} /></li>)}</ul></div>
  if ('not' in rule && typeof rule.not === 'object') return <div className="rule"><b>Not</b><ul><li><RuleTree rule={rule.not as Rule} /></li></ul></div>
  const { path, ...rest } = rule as { path: string } & Record<string, unknown>
  return <span className="condition"><code>{path === '.' || path === '@' ? 'it' : path}</code>{Object.entries(rest).map(([op, value]) => op === 'every' || op === 'some' ? <span key={op}>: {op === 'every' ? 'every entry' : 'at least one entry'} <RuleTree rule={value as Rule} /></span> : <span key={op}> {op === 'eq' ? 'is' : op === 'empty' ? (value ? 'is empty' : 'is not empty') : op === 'exists' ? (value ? 'is set' : 'is not set') : (OPERATORS[op] ?? op.replaceAll('_', ' '))} {op !== 'empty' && op !== 'exists' && <code>{show(value)}</code>}</span>)}</span>
}
