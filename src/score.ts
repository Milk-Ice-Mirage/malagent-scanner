import type { Finding, Severity } from './types.js';

const WEIGHT: Record<Severity, number> = { high: 15, medium: 6, low: 2 };

/**
 * Exponential decay over weighted findings: one high finding costs ~17 points,
 * and many findings approach 0 without hitting it. Accepted and ignored risks cost nothing.
 */
export function score(findings: Finding[]): number {
  // Risks you accepted or marked as false positives do not count.
  const penalty = findings.reduce((s, f) => s + (f.status === 'accepted' || f.status === 'ignored' ? 0 : WEIGHT[f.severity]), 0);
  return Math.round(100 * Math.exp(-penalty / 80));
}

export type Grade = 'good' | 'attention' | 'risk';

export function grade(score: number): Grade {
  return score >= 90 ? 'good' : score >= 70 ? 'attention' : 'risk';
}
