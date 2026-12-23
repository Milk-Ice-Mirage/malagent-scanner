import stringWidth from 'string-width';
import type { Category, Severity } from '../types.js';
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
