import type { Finding, Severity } from '../types.js';
import type { ScanResult } from '../engine.js';
import { grade } from '../score.js';
import { tr } from '../i18n/index.js';
import { catLabel, findingsCount, gradeLabel, padDisplay, refsLine, sevLabel, stateSummary, statusTag } from './labels.js';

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
  out.push('', `🌶️  ${c.bold('mala')} — ${tr('ui.header', 'agent security checkup')}`, '');
  out.push(`  ${padDisplay(tr('text.agentsFound', 'Agents found'), 16)} ${result.agents.filter((a) => a.kind !== 'tool').map((a) => a.name).join(', ') || c.gray(tr('ui.noneFound', 'none found'))}`);
  const tools = result.agents.filter((a) => a.kind === 'tool');
  if (tools.length) out.push(`  ${padDisplay(tr('ui.addons', 'Add-ons'), 16)} ${tools.map((a) => a.name).join(', ')}  ${c.gray(tr('text.reportHint', '(mala report shows what they do)'))}`);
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
  for (const e of result.errors) out.push(c.yellow(`  ${tr('text.warning', 'warning')}: ${e}`));
  out.push('');
  return out.join('\n');
}
