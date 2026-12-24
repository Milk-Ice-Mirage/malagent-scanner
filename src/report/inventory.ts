import type { Behavior, Executable, HookEntry, Inventory, Owner } from '../inventory.js';
import type { ToolTarget } from '../types.js';
import { tr } from '../i18n/index.js';
import { agentName, carriesLabel, formatBytes } from '../rules/tools.js';
import { c } from './text.js';
import { padDisplay } from './labels.js';

const BEHAVIOR_EN: Record<Behavior, string> = {
  'remote-script': 'runs a script downloaded from the internet',
  obfuscated: 'runs obfuscated code',
  'reads-credentials': 'reads credentials or keys',
  uploads: 'uploads data',
  network: 'uses the network',
  'env-dump': 'dumps environment variables',
  'writes-tmp': 'writes to /tmp',
  'runs-from-tmp': 'runs a program from /tmp',
  'writes-files': 'writes files',
  persistence: 'changes shell startup, SSH or autostart files',
  deletes: 'deletes files recursively',
  'hardcoded-credential': 'has a credential in the command',
  background: 'keeps running in the background',
  'runs-agent': 'starts an agent itself',
};
export const RISKY: Behavior[] = ['remote-script', 'obfuscated', 'reads-credentials', 'uploads', 'persistence', 'runs-from-tmp', 'deletes', 'hardcoded-credential'];
export const behaviorLabel = (b: Behavior) => tr(`inv.does.${b}`, BEHAVIOR_EN[b]);

/** What the hook is handed, by event. */
const EVENT_EN: Record<string, string> = {
  pretooluse: 'before each tool call, with its input',
  posttooluse: 'after each tool call, with its input and output',
  beforetool: 'before each tool call, with its input',
  aftertool: 'after each tool call, with its input and output',
  userpromptsubmit: 'every message you send',
  sessionstart: 'when a session starts',
  sessionend: 'when a session ends',
  stop: 'when the agent finishes a reply',
  subagentstop: 'when a sub-agent finishes',
  notification: 'on notifications',
  precompact: 'before the conversation is compacted',
};
const eventLabel = (e?: string) => {
  const k = (e ?? '').toLowerCase();
  return EVENT_EN[k] ? tr(`inv.event.${k}`, EVENT_EN[k]!) : '';
};

/** Events whose payload is your content: listed first, and summed up in "gets". */
const SENSITIVE = ['userpromptsubmit', 'pretooluse', 'posttooluse', 'beforetool', 'aftertool'];

/** "PreToolUse [Bash], PostToolUse", or for many: "29 events: UserPromptSubmit, PreToolUse, PostToolUse, …" */
export function whenLabel(h: HookEntry): string {
  const source = h.source === 'statusline' ? tr('inv.source.statusline', 'status line') : h.source === 'other' ? tr('inv.source.other', 'other command (notify, helper)') : h.source;
  const name = (e: HookEntry['events'][number]) => `${e.event ?? source}${e.matcher && e.matcher !== '*' && e.matcher !== '.*' ? ` [${e.matcher}]` : ''}`;
  // The same command can be hooked on one event several times: count it once, with ×n.
  const counts = new Map<string, number>();
  for (const e of [...h.events].sort((a, b) => rank(a.event) - rank(b.event))) counts.set(name(e), (counts.get(name(e)) ?? 0) + 1);
  const names = [...counts].map(([n, k]) => (k > 1 ? `${n} ×${k}` : n));
  if (names.length <= 3) return names.join(', ');
  return tr('inv.events', '{count} events: {list}, …', { count: names.length, list: names.slice(0, 3).join(', ') });
}
const rank = (e?: string) => {
  const i = SENSITIVE.indexOf((e ?? '').toLowerCase());
  return i === -1 ? 99 : i;
};

/** What a hook sees, over all its events: the most telling ones. */
export function getsLabel(h: HookEntry): string {
  const keys = [...new Set(h.events.map((e) => (e.event ?? '').toLowerCase()))].filter((k) => EVENT_EN[k]).sort((a, b) => rank(a) - rank(b));
  const top = keys.filter((k) => SENSITIVE.includes(k));
  return (top.length ? top : keys.slice(0, 2)).map((k) => eventLabel(k)).join(' · ');
}

export const ownerLabel = (o: Owner) => (o.type === 'user' ? tr('inv.owner.user', 'you') : o.type === 'managed' ? tr('inv.owner.managed', 'your organization (managed settings)') : o.type === 'plugin' ? tr('inv.owner.plugin', 'plugin {name}', { name: o.name ?? '' }) : tr('inv.owner.tool', 'add-on {name}', { name: o.name ?? '' }));

export function runLabel(r: Executable): string {
  if (r.type === 'missing') return tr('inv.run.missing', '{path} (not found)', { path: r.path });
  if (r.type === 'binary') return tr('inv.run.binary', '{path} (compiled program, {size}, {signer}: malax cannot see what it does)', { path: r.path, size: formatBytes(r.bytes ?? 0), signer: signerLabel(r.signer) });
  const does = r.does?.length ? r.does.map(behaviorLabel).join(' · ') : r.does ? tr('inv.run.nothing', 'nothing malax flags') : tr('inv.run.tooBig', 'too large to read');
  return tr('inv.run.script', '{path} (script, {size}): {does}', { path: r.path, size: formatBytes(r.bytes ?? 0), does });
}

export function signerLabel(s?: Executable['signer']): string {
  if (!s) return tr('inv.signer.unknown', 'signature not checked');
  if (s.status === 'unsigned') return tr('inv.signer.unsigned', 'not signed');
  if (s.status === 'adhoc') return tr('inv.signer.adhoc', 'ad-hoc signature, no developer identity');
  const who = s.authority?.replace(/^Developer ID Application:\s*/, '') ?? s.identifier ?? '?';
  return tr('inv.signer.signed', 'signed by {who}', { who });
}

const tilde = (p: string, home: string) => (home && p.startsWith(home) ? `~${p.slice(home.length)}` : p);

export function toolLines(t: ToolTarget, home: string): Array<[label: string, value: string]> {
  const rows: Array<[string, string]> = [];
  if (t.integrations.length) {
    rows.push([tr('inv.tool.hooks', 'Hooks into'), t.integrations.map((i) => `${agentName(i.agent)}: ${tr('tool.hooks', '{count} hooks', { count: i.hooks })} (${i.events.join(', ')})`).join(' · ')]);
  }
  const changes = [
    ...t.shellRc.map((l) => `${l.file}:${l.line} ${/\bPATH\b/.test(l.text) ? tr('inv.tool.path', 'adds itself to PATH') : l.text}`),
    ...t.gitConfig.map((g) => `${g.file} ${g.key}${g.key.startsWith('trace2.') ? ` (${tr('inv.tool.trace2', 'every git command reports to it')})` : ''}`),
    ...(t.shims.length ? [tr('inv.tool.shims', 'replaces {commands} on PATH', { commands: t.shims.join(', ') })] : []),
  ];
  if (changes.length) rows.push([tr('inv.tool.changes', 'Changed'), changes.join(' · ')]);
  for (const d of t.dataStores.filter((x) => x.bytes >= 1024)) {
    const tables = d.tables?.filter((x) => x.rows > 0).map((x) => tr('inv.tool.rows', '{table} {rows} rows', { table: x.name, rows: x.rows.toLocaleString('en-US') })).join(', ');
    rows.push([tr('inv.tool.data', 'Keeps'), `${d.path}  ${formatBytes(d.bytes)}${tables ? `  ${tables}` : ''}`]);
  }
  for (const n of t.network) {
    const parts = [tr('inv.tool.requests', '{count} requests', { count: n.requests })];
    if (n.sent) parts.push(tr('tool.sent', '{count} confirmed sent', { count: n.sent }));
    if (n.failed) parts.push(tr('tool.failed', '{count} failures', { count: n.failed }));
    if (n.carries.length) parts.push(tr('tool.carries', 'carrying {what}', { what: n.carries.map(carriesLabel).join(', ') }));
    if (n.events.length) parts.push(tr('inv.tool.events', 'events {list}', { list: n.events.join(', ') }));
    rows.push([tr('inv.tool.network', 'Network (from its logs)'), `${n.host}: ${parts.join(', ')}`]);
  }
  const telemetry = Object.entries(t.settings).filter(([k]) => /telemetry|analytics|tracking|metrics/i.test(k));
  if (telemetry.length) rows.push([tr('inv.tool.settings', 'Telemetry setting'), telemetry.map(([k, v]) => `${k} = ${JSON.stringify(v)}`).join(' · ')]);
  for (const p of t.processes) rows.push([tr('inv.tool.running', 'Running'), `pid ${p.pid}  ${tilde(p.command, home)}`]);
  return rows;
}

export function instructionsCount(i: Inventory['agents'][number]['instructions']): number {
  return Object.values(i).reduce((n, v) => n + (v ?? 0), 0);
}

/** Hooks that see the most come first: content events, then the number of events. */
export function sortHooks(hs: HookEntry[]): HookEntry[] {
  const weight = (h: HookEntry) => Math.min(...h.events.map((e) => rank(e.event))) * 1000 - h.events.length;
  return [...hs].sort((a, b) => weight(a) - weight(b));
}

// ---------------------------------------------------------------------------
// Plain text
// ---------------------------------------------------------------------------

export function renderInventoryText(inv: Inventory, home: string): string {
  const out: string[] = ['', `🌶️  ${c.bold('malax')} — ${tr('inv.header', 'what is wired into your agents')}`, ''];
  const head = [tr('inv.col.agent', 'Agent'), tr('inv.col.hooks', 'Hooks (you / org / plugins / add-ons)'), tr('inv.col.mcp', 'MCP servers'), tr('inv.col.plugins', 'Plugins'), tr('inv.col.instructions', 'Skills & commands'), tr('inv.col.traces', 'Traces')];
  const widths = [14, 38, 12, 9, 18, 0];
  const row = (cells: string[]) => `  ${cells.map((x, i) => (widths[i] ? padDisplay(x, widths[i]!) : x)).join('')}`;
  out.push(c.gray(row(head)));
  for (const a of inv.agents) {
    out.push(
      row([
        a.name,
        `${a.hooks} (${a.owners.user} / ${a.owners.managed} / ${a.owners.plugin} / ${a.owners.tool})`,
        String(a.mcpServers.total),
        String(a.plugins),
        String(instructionsCount(a.instructions)),
        tr('inv.traces', '{files} files, {size}', { files: a.traces.files, size: formatBytes(a.traces.bytes) }),
      ]),
    );
  }

  if (inv.blackBoxes.length) {
    out.push('', c.bold(tr('inv.boxes.title', 'Black boxes: compiled programs your agents run on their own')));
    for (const b of inv.blackBoxes) {
      out.push(`  ${tilde(b.path, home)}  ${c.gray(formatBytes(b.bytes))}`);
      out.push(`    ${c.gray(signerLabel(b.signer))}`);
      out.push(`    ${b.uses.map((u) => tr('inv.boxes.use', '{agent}: {count} events ({owner})', { agent: agentName(u.agent), count: u.events, owner: ownerLabel(u.owner) })).join(' · ')}`);
    }
  }

  out.push('', c.bold(tr('inv.hooks.title', 'What the hooks do')));
  for (const a of inv.agents) {
    const hooks = sortHooks(inv.hooks.filter((h) => h.agent === a.id));
    if (hooks.length === 0) continue;
    out.push('', `  ${c.bold(a.name)}`);
    for (const h of hooks) out.push(...hookText(h));
  }

  if (inv.mcpServers.length) {
    out.push('', c.bold(tr('inv.mcp.title', 'MCP servers')));
    for (const m of inv.mcpServers) out.push(`  ${padDisplay(agentName(m.agent), 13)} ${padDisplay(m.name, 22)} ${c.gray(padDisplay(m.transport, 6))} ${m.target}${m.owner.type !== 'user' ? c.gray(`  (${ownerLabel(m.owner)})`) : ''}`);
  }

  if (inv.tools.length) {
    out.push('', c.bold(tr('inv.tools.title', 'Add-ons that plug into your agents')));
    for (const t of inv.tools) {
      out.push('', `  ${c.bold(t.name)}${t.version ? ` ${t.version}` : ''}  ${c.gray(t.home)}${t.homepage ? c.gray(`  ${t.homepage}`) : ''}`);
      for (const [label, value] of toolLines(t, home)) out.push(`    ${c.gray(padDisplay(label, 22))} ${value}`);
    }
  }
  out.push('', c.gray(`  ${tr('inv.footer', 'Read-only: malax read config files, scripts and logs, and ran nothing. Run `malax` for findings.')}`), '');
  return out.join('\n');
}

/** "label value", without the space after a full-width colon. */
const labeled = (label: string, value: string) => `${c.gray(label)}${label.endsWith('：') ? '' : ' '}${value}`;

function hookText(h: HookEntry): string[] {
  const gets = getsLabel(h);
  const lines = [`    ${c.cyan(whenLabel(h))}  ${c.gray(ownerLabel(h.owner))}`];
  lines.push(`      ${h.command}`);
  if (gets) lines.push(`      ${labeled(tr('inv.gets', 'gets:'), gets)}`);
  const does = h.does.map((b) => (RISKY.includes(b) ? c.yellow(behaviorLabel(b)) : behaviorLabel(b)));
  if (does.length) lines.push(`      ${labeled(tr('inv.does', 'does:'), does.join(' · '))}`);
  for (const r of h.runs) lines.push(`      ${labeled(tr('inv.runs', 'runs:'), runLabel(r))}`);
  return lines;
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

const cell = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function renderInventoryMarkdown(inv: Inventory, home: string): string {
  const out: string[] = [`# ${tr('inv.md.title', 'Agent inventory')}`, '', `${tr('inv.md.generated', 'Generated by malax on {date}. Read-only: config files, scripts and logs were read, nothing was run.', { date: inv.generatedAt.slice(0, 16).replace('T', ' ') })}`, ''];
  out.push(`| ${[tr('inv.col.agent', 'Agent'), tr('inv.col.hooks', 'Hooks (you / org / plugins / add-ons)'), tr('inv.col.mcp', 'MCP servers'), tr('inv.col.plugins', 'Plugins'), tr('inv.col.instructions', 'Skills & commands'), tr('inv.col.traces', 'Traces')].join(' | ')} |`, '|---|---|---|---|---|---|');
  for (const a of inv.agents) {
    out.push(`| ${a.name} | ${a.hooks} (${a.owners.user} / ${a.owners.managed} / ${a.owners.plugin} / ${a.owners.tool}) | ${a.mcpServers.total} | ${a.plugins} | ${instructionsCount(a.instructions)} | ${tr('inv.traces', '{files} files, {size}', { files: a.traces.files, size: formatBytes(a.traces.bytes) })} |`);
  }
  if (inv.blackBoxes.length) {
    out.push('', `## ${tr('inv.boxes.title', 'Black boxes: compiled programs your agents run on their own')}`, '', `| ${tr('inv.md.program', 'Program')} | ${tr('inv.md.signer', 'Signature')} | ${tr('inv.md.hooks', 'Hooked into')} |`, '|---|---|---|');
    for (const b of inv.blackBoxes) out.push(`| \`${cell(tilde(b.path, home))}\` (${formatBytes(b.bytes)}) | ${cell(signerLabel(b.signer))} | ${cell(b.uses.map((u) => tr('inv.boxes.use', '{agent}: {count} events ({owner})', { agent: agentName(u.agent), count: u.events, owner: ownerLabel(u.owner) })).join('; '))} |`);
  }
  out.push('', `## ${tr('inv.hooks.title', 'What the hooks do')}`);
  for (const a of inv.agents) {
    const hooks = sortHooks(inv.hooks.filter((h) => h.agent === a.id));
    if (hooks.length === 0) continue;
    out.push('', `### ${a.name}`, '', `| ${[tr('inv.md.when', 'When'), tr('inv.md.owner', 'From'), tr('inv.md.command', 'Command'), tr('inv.md.does', 'What it does')].join(' | ')} |`, '|---|---|---|---|');
    for (const h of hooks) {
      const when = whenLabel(h);
      const does = [...h.does.map((b) => (RISKY.includes(b) ? `**${behaviorLabel(b)}**` : behaviorLabel(b))), ...h.runs.map((r) => `${tr('inv.runs', 'runs:')}${tr('inv.runs', 'runs:').endsWith('：') ? '' : ' '}${runLabel(r)}`)].join('<br>');
      out.push(`| ${cell(when)}${getsLabel(h) ? `<br><sub>${cell(getsLabel(h))}</sub>` : ''} | ${cell(ownerLabel(h.owner))} | \`${cell(h.command)}\` | ${cell(does) || '—'} |`);
    }
  }
  if (inv.mcpServers.length) {
    out.push('', `## ${tr('inv.mcp.title', 'MCP servers')}`, '', `| Agent | ${tr('inv.md.name', 'Name')} | ${tr('inv.md.transport', 'Transport')} | ${tr('inv.md.target', 'Runs / connects to')} | ${tr('inv.md.owner', 'From')} |`, '|---|---|---|---|---|');
    for (const m of inv.mcpServers) out.push(`| ${agentName(m.agent)} | ${cell(m.name)} | ${m.transport} | \`${cell(m.target)}\` | ${cell(ownerLabel(m.owner))} |`);
  }
  if (inv.tools.length) {
    out.push('', `## ${tr('inv.tools.title', 'Add-ons that plug into your agents')}`);
    for (const t of inv.tools) {
      out.push('', `### ${t.name}${t.version ? ` ${t.version}` : ''}`, '', `\`${t.home}\`${t.homepage ? ` · ${t.homepage}` : ''}`, '', '| | |', '|---|---|');
      for (const [label, value] of toolLines(t, home)) out.push(`| ${cell(label)} | ${cell(value)} |`);
    }
  }
  out.push('');
  return out.join('\n');
}
