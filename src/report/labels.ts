import stringWidth from 'string-width';
import type { Category, Finding, Severity } from '../types.js';
import { tr } from '../i18n/index.js';
import type { Grade } from '../score.js';
import { refIds } from '../standards.js';
import type { Refs } from '../types.js';

/** Pad by terminal display width, so CJK text lines up. */
export function padDisplay(s: string, width: number): string {
  return s + ' '.repeat(Math.max(0, width - stringWidth(s)));
}

const SEV_EN: Record<Severity, string> = { high: 'HIGH', medium: 'MEDIUM', low: 'LOW' };
export const sevLabel = (s: Severity) => tr(`sev.${s}`, SEV_EN[s]);

export const catLabel = (c: Category) => tr(`cat.${c}`, c);

const STAGE_EN: Record<Category, string> = {
  hooks: 'Hooks',
  mcp: 'MCP servers',
  plugins: 'Plugins & skills',
  perms: 'Permissions',
  vulns: 'Known vulnerabilities',
  traces: 'Agent traces',
};
export const stageLabel = (c: Category) => tr(`ui.stage.${c}`, STAGE_EN[c]);

export const findingsCount = (n: number) => (n === 1 ? tr('ui.findings.one', '{count} finding', { count: n }) : tr('ui.findings.other', '{count} findings', { count: n }));

const GRADE_EN: Record<Grade, string> = { good: 'looking good', attention: 'needs attention', risk: 'at risk' };
export const gradeLabel = (g: Grade) => tr(`ui.grade.${g}`, GRADE_EN[g]);

/** "AVE-2026-00004 · ASI05 · MCP05 · CWE-494" */
export const refsLine = (refs: Refs | undefined) => refIds(refs).join(' · ');

const STATUS_EN = { new: 'new', accepted: 'accepted', ignored: 'false positive' } as const;
/** Tag shown next to a finding: "new" the first time it is seen, "accepted" or "false positive" once you decide. Open findings get none. */
export const statusTag = (f: Finding): string | undefined => (f.status && f.status !== 'open' ? tr(`ui.status.${f.status}`, STATUS_EN[f.status]) : undefined);

/** "· 3 accepted · 2 resolved since last scan · 1150 trace files unchanged" */
export function stateSummary(r: { findings: Finding[]; resolved?: number; stats: { traceCached: number } }): string[] {
  const parts: string[] = [];
  const fresh = r.findings.filter((f) => f.status === 'new').length;
  const accepted = r.findings.filter((f) => f.status === 'accepted').length;
  const ignored = r.findings.filter((f) => f.status === 'ignored').length;
  if (fresh) parts.push(tr('ui.summary.new', '{count} new', { count: fresh }));
  if (accepted) parts.push(tr('ui.summary.accepted', '{count} accepted', { count: accepted }));
  if (ignored) parts.push(tr('ui.summary.ignored', '{count} false positives hidden', { count: ignored }));
  if (r.resolved) parts.push(tr('ui.summary.resolved', '{count} resolved since last scan', { count: r.resolved }));
  if (r.stats.traceCached) parts.push(tr('ui.summary.cached', '{count} trace files unchanged, skipped', { count: r.stats.traceCached }));
  return parts;
}
