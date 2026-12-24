import { homedir } from 'node:os';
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

export const HOOK_OWNERS = ['user', 'managed', 'plugin', 'tool'] as const;
export type HookOwnerKey = (typeof HOOK_OWNERS)[number];
const OWNER_SHORT_EN: Record<HookOwnerKey, string> = { user: 'you', managed: 'org', plugin: 'plugins', tool: 'add-ons' };
export const hookOwnerShort = (k: HookOwnerKey) => tr(`ui.hooks.${k}`, OWNER_SHORT_EN[k]);

/**
 * Hook-owner colors for a dark terminal: the first four categorical slots (dark steps),
 * validated as adjacent pairs in this order. Identity never rests on color alone: the
 * legend names each, and the counts sit in their own columns.
 */
export const HOOK_COLORS: Record<HookOwnerKey, string> = { user: '#338ced', managed: '#e76624', plugin: '#00a888', tool: '#d28e05' };

export interface HookSummary {
  agents: Array<{ name: string; total: number; owners: Record<HookOwnerKey, number> }>;
  blackBoxes: number;
}

/** Cells per owner in a stacked bar `width` wide at the agent with the most hooks (largest remainder; at least 1 for a non-zero owner). */
export function hookBar(owners: Record<HookOwnerKey, number>, total: number, max: number, width: number): Array<{ key: HookOwnerKey; cells: number }> {
  const cells = Math.max(1, Math.round((total / Math.max(1, max)) * width));
  const parts = HOOK_OWNERS.filter((k) => owners[k] > 0).map((k) => {
    const exact = (owners[k] / total) * cells;
    return { key: k, cells: Math.max(1, Math.floor(exact)), rest: exact - Math.floor(exact) };
  });
  let left = cells - parts.reduce((n, p) => n + p.cells, 0);
  for (const p of [...parts].sort((x, y) => y.rest - x.rest)) {
    if (left <= 0) break;
    p.cells++;
    left--;
  }
  return parts.map(({ key, cells: n }) => ({ key, cells: n }));
}

export const hookBoxesLine = (n: number) => tr('ui.hooks.boxesShort', '{count} compiled programs run on their own, and malax cannot see what they do', { count: n });
/**
 * A clickable link (OSC 8) in terminals that support it; others show the text alone.
 * Off when output is not a terminal, with TERM=dumb, or with MALAX_NO_LINKS set.
 */
export function termLink(text: string, url: string, tty = !!process.stdout.isTTY): string {
  if (!tty || process.env.TERM === 'dumb' || process.env.MALAX_NO_LINKS) return text;
  return `\x1b]8;;${url}\x07${text}\x1b]8;;\x07`;
}

/** file:// URL for a report path shown as ~/… */
export function fileUrl(file: string): string {
  const abs = file.startsWith('~/') ? `${homedir()}${file.slice(1)}` : file;
  return `file://${encodeURI(abs.replace(/\\/g, '/')).replace(/#/g, '%23').replace(/\?/g, '%3F')}`;
}

export const reportLine = (file: string, tty?: boolean) => tr('ui.report', 'Full report: {file}', { file: termLink(file, fileUrl(file), tty) });

/** Column layout of the hook panel, shared by the TUI and plain text. */
export function hookPanelLayout(h: HookSummary): { nameWidth: number; colWidths: Record<HookOwnerKey, number> } {
  const nameWidth = Math.max(12, ...h.agents.map((a) => stringWidth(a.name))) + 2;
  const colWidths = Object.fromEntries(HOOK_OWNERS.map((k) => [k, Math.max(5, stringWidth(hookOwnerShort(k)) + 4)])) as Record<HookOwnerKey, number>;
  return { nameWidth, colWidths };
}

export const displayWidth = (s: string) => stringWidth(s);

/** Pad on the left by display width. */
export function padStartDisplay(s: string, width: number): string {
  return ' '.repeat(Math.max(0, width - stringWidth(s))) + s;
}
