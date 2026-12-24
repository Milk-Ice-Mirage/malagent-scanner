import type { Finding, Severity } from '../types.js';
import type { ScanResult } from '../engine.js';
import { grade } from '../score.js';
import { tr } from '../i18n/index.js';
import { catLabel, findingsCount, gradeLabel, padDisplay, refsLine, sevLabel, stateSummary, statusTag, HOOK_OWNERS, HOOK_COLORS, hookBar, hookBoxesLine, hookOwnerShort, hookPanelLayout, padStartDisplay, displayWidth, reportLine, type HookSummary } from './labels.js';

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: string) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
export const c = {
  red: paint('31'),
  yellow: paint('33'),
  green: paint('32'),
  cyan: paint('36'),
  gray: paint('90'),
  bold: paint('1'),
};

const hex = (h: string) => (s: string) => (useColor ? `\x1b[38;2;${parseInt(h.slice(1, 3), 16)};${parseInt(h.slice(3, 5), 16)};${parseInt(h.slice(5, 7), 16)}m${s}\x1b[0m` : s);
const BAR_WIDTH = 24;
const SHADE = { user: '█', managed: '▓', plugin: '▒', tool: '░' } as const;

/** The hook panel: per agent, a bar stacked by who installed the hooks, and the counts under a legend. */
export function renderHookPanel(h: HookSummary | undefined): string[] {
  if (!h?.agents.length) return [];
  const { nameWidth, colWidths } = hookPanelLayout(h);
  const max = Math.max(...h.agents.map((a) => a.total));
  const legend = HOOK_OWNERS.map((k) => ' '.repeat(Math.max(0, colWidths[k] - 2 - displayWidth(hookOwnerShort(k)))) + `${useColor ? hex(HOOK_COLORS[k])('■') : SHADE[k]} ${c.gray(hookOwnerShort(k))}`).join('');
  const out = [`  ${c.bold(padDisplay('Hooks', nameWidth + 5 + BAR_WIDTH + 2))}${legend}`];
  for (const a of h.agents) {
    const segs = hookBar(a.owners, a.total, max, BAR_WIDTH);
    const used = segs.reduce((n, x) => n + x.cells, 0);
    // Without color, each owner gets its own shade so the bar still reads.
    const bar = segs.map((x) => (useColor ? hex(HOOK_COLORS[x.key])('█'.repeat(x.cells)) : SHADE[x.key].repeat(x.cells))).join('') + ' '.repeat(BAR_WIDTH - used);
    const counts = HOOK_OWNERS.map((k) => (a.owners[k] ? padStartDisplay(String(a.owners[k]), colWidths[k]) : c.gray(padStartDisplay('–', colWidths[k])))).join('');
    out.push(`  ${padDisplay(a.name, nameWidth)}${c.bold(String(a.total).padStart(3))}  ${bar}  ${counts}`);
  }
  if (h.blackBoxes) out.push(`  ${c.yellow('⚠')} ${c.gray(hookBoxesLine(h.blackBoxes))}`);
  return out;
}

const SEV_COLOR: Record<Severity, (s: string) => string> = { high: c.red, medium: c.yellow, low: c.cyan };
const INDENT = ' '.repeat(18);

function scoreLine(score: number): string {
  const g = grade(score);
  const color = g === 'good' ? c.green : g === 'attention' ? c.yellow : c.red;
  const icon = g === 'good' ? '✅' : g === 'attention' ? '⚠️ ' : '🚨';
  return `${color(c.bold(`${score} / 100`))}   ${icon} ${gradeLabel(g)}`;
}

export function renderFinding(f: Finding, verbose = false): string {
  const tag = statusTag(f);
  const tagText = tag ? ` ${f.status === 'new' ? c.green(`[${tag}]`) : c.gray(`[${tag}]`)}` : '';
  const muted = f.status === 'accepted' || f.status === 'ignored';
  const sev = muted ? c.gray : SEV_COLOR[f.severity];
  const lines = [`  ${sev(padDisplay(sevLabel(f.severity), 7))} ${c.gray(padDisplay(catLabel(f.category), 7))} ${f.title}${f.occurrences > 1 ? c.gray(` (×${f.occurrences})`) : ''}${tagText}`];
  lines.push(`${INDENT}${c.gray(f.location)}`);
  if (f.evidence) lines.push(`${INDENT}${f.evidence}`);
  if (f.statusReason) lines.push(`${INDENT}${c.gray(tr('ui.statusReason', 'Reason: {reason}', { reason: f.statusReason }))}`);
  if (verbose) {
    lines.push(`${INDENT}${c.bold(tr('ui.why', 'Why'))} ${f.why}`);
    lines.push(`${INDENT}${c.bold(tr('ui.fix', 'Fix'))} ${f.fix}`);
    const refs = refsLine(f.refs);
    lines.push(`${INDENT}${c.gray([f.id, f.rule, f.plugin, refs].filter(Boolean).join(' · '))}`);
  }
  return lines.join('\n');
}

export function renderText(result: ScanResult, findings: Finding[], verbose = false): string {
  const out: string[] = [];
  out.push('', `🌶️  ${c.bold('malax')} — ${tr('ui.header', 'agent security checkup')}`, '');
  out.push(`  ${padDisplay(tr('text.agentsFound', 'Agents found'), 16)} ${result.agents.filter((a) => a.kind !== 'tool').map((a) => a.name).join(', ') || c.gray(tr('ui.noneFound', 'none found'))}`);
  const tools = result.agents.filter((a) => a.kind === 'tool');
  if (tools.length) out.push(`  ${padDisplay(tr('ui.addons', 'Add-ons'), 16)} ${tools.map((a) => a.name).join(', ')}  ${c.gray(tr('text.reportHint', '(malax report shows what they do)'))}`);
  const panel = renderHookPanel(result.hooks);
  if (panel.length) out.push('', ...panel, '');
  out.push(`  ${padDisplay(tr('ui.score', 'Score'), 16)} ${scoreLine(result.score)}`);
  out.push('');
  if (findings.length === 0) {
    out.push(`  ${c.green(tr('ui.noFindings', 'No findings.'))} 🌶️`);
  } else {
    for (const f of findings) out.push(renderFinding(f, verbose), '');
  }
  const summary = tr('text.summary', '{findings} · {rules} rules · {targets} config items · {files} trace files · {secs}s', {
    findings: findingsCount(findings.length),
    rules: result.stats.rules,
    targets: result.stats.targets,
    files: result.stats.traceFiles,
    secs: (result.durationMs / 1000).toFixed(1),
  });
  const extra = result.plugins.length > 1 ? ` · ${tr('text.plugins', 'plugins: {list}', { list: result.plugins.map((p) => p.name).join(', ') })}` : '';
  out.push(c.gray(`  ${summary}${extra}`));
  const state = stateSummary(result);
  if (state.length) out.push(c.gray(`  ${state.join(' · ')}`));
  if (result.reportFile) out.push(`  📄 ${reportLine(result.reportFile)}`);
  if (result.reportError) out.push(`  ${c.yellow(`⚠ ${result.reportError}`)}`);
  for (const e of result.errors) out.push(c.yellow(`  ${tr('text.warning', 'warning')}: ${e}`));
  out.push('');
  return out.join('\n');
}
