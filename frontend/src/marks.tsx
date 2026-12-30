import type { ReactNode } from 'react'
import type { Severity } from './types'

// Severity is drawn as shape, colour and word, so it never depends on colour alone.
const SHAPES: Record<Severity, ReactNode> = {
  critical: <path d="M6 0l6 6-6 6-6-6z" />,
  high: <path d="M6 1l6 10H0z" />,
  medium: <rect x="1.5" y="1.5" width="9" height="9" />,
  low: <circle cx="6" cy="6" r="4" fill="none" strokeWidth="2" stroke="currentColor" />,
}
export const SeverityShape = ({ level }: { level: Severity }) => <g className={`mark ${level}`} fill="currentColor">{SHAPES[level]}</g>
export const SeverityMark = ({ level }: { level: Severity }) => <svg className={`mark ${level}`} viewBox="0 0 12 12" width="11" height="11" aria-hidden="true" fill="currentColor">{SHAPES[level]}</svg>
export const SeverityTag = ({ level }: { level: Severity }) => <span className="severity"><SeverityMark level={level} />{level}</span>
