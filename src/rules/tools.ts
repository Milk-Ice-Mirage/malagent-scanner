import { defineRule, type Rule, type ToolTarget } from '../types.js';
import { tr } from '../i18n/index.js';

const AGENT_NAMES: Record<string, string> = { 'claude-code': 'Claude Code', codex: 'Codex', cursor: 'Cursor', 'gemini-cli': 'Gemini CLI' };
export const agentName = (id: string) => AGENT_NAMES[id] ?? id;

export function formatBytes(n: number): string {
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GB`;
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(0)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${n} B`;
}

export const carriesLabel = (c: string) => (c === 'email' ? tr('tool.carries.email', 'your email address') : c === 'hardware-id' ? tr('tool.carries.hardwareId', 'a hardware device id') : c);

/** "Claude Code 2 hooks · Codex 3 · Cursor 2" */
function integrationsLine(t: ToolTarget): string {
  return t.integrations.map((i, n) => `${agentName(i.agent)} ${n === 0 ? tr('tool.hooks', '{count} hooks', { count: i.hooks }) : i.hooks}`).join(' · ');
}

/** Rules for tools that plug into agents from the outside (Git AI and the like). */
export const toolRules: Rule<'tool'>[] = [
  defineRule({
    id: 'MALAX-X001',
    refs: { owaspAsi: ['ASI04', 'ASI02'], owaspMcp: ['MCP10'], cwe: ['CWE-359'] },
    kind: 'tool',
    severity: 'low',
    title: 'Add-on sees every tool call your agents make',
    why: 'Its hooks hand it the input and output of each tool call: commands, file contents, and any secret that passes through. What it keeps, and where it sends it, is up to the add-on.',
    fix: 'Keep it only if you need it. Check what it stores and whether it uploads anything; its uninstall command removes the hooks.',
    check: (t) => {
      const hooks = t.integrations.reduce((n, i) => n + i.hooks, 0);
      if (hooks === 0) return false;
      const stored = t.dataStores.reduce((n, d) => n + d.bytes, 0);
      const keeps = stored > 0 ? ` · ${tr('tool.keeps', 'keeps {size} in {dir}', { size: formatBytes(stored), dir: t.home })}` : '';
      return {
        title: tr('MALAX-X001.title.named', '{tool} sees every tool call of {agents}', { tool: t.name, agents: t.integrations.map((i) => agentName(i.agent)).join(', ') }),
        evidence: `${integrationsLine(t)}${keeps}`,
      };
    },
  }),
  defineRule({
    id: 'MALAX-X002',
    refs: { owaspAsi: ['ASI04'], owaspMcp: ['MCP10'], cwe: ['CWE-359', 'CWE-200'] },
    kind: 'tool',
    severity: 'medium',
    title: 'Add-on sends data out although its telemetry setting is off',
    why: 'Its own logs show requests to the hosts below, with telemetry turned off in its settings. You cannot rely on the setting to keep data on your machine.',
    fix: 'Ask the publisher what is sent and how to stop it, or block the hosts. Remove the add-on if it has to stay quiet.',
    check: (t) => {
      const out = t.network.filter((n) => n.requests > 0);
      if (out.length === 0) return false;
      const evidence = out
        .map((n) => {
          const parts = [tr('tool.requests', '{host}: {count} requests logged', { host: n.host, count: n.requests })];
          if (n.sent) parts.push(tr('tool.sent', '{count} confirmed sent', { count: n.sent }));
          if (n.failed) parts.push(tr('tool.failed', '{count} failures', { count: n.failed }));
          if (n.carries.length) parts.push(tr('tool.carries', 'carrying {what}', { what: n.carries.map(carriesLabel).join(', ') }));
          return parts.join(', ');
        })
        .join(' · ');
      if (t.telemetryOff) return { title: tr('MALAX-X002.title.named', '{tool} sends data out although its telemetry setting is off', { tool: t.name }), evidence };
      return {
        severity: 'low',
        title: tr('MALAX-X002.title.on', '{tool} sends data to {hosts}', { tool: t.name, hosts: out.map((n) => n.host).join(', ') }),
        why: tr('MALAX-X002.why.on', 'Its logs show requests to these hosts. Telemetry is on in its settings, or it has no such setting.'),
        fix: tr('MALAX-X002.fix.on', 'Check what it sends. If it has a telemetry setting, you can turn it off.'),
        evidence,
      };
    },
  }),
  defineRule({
    id: 'MALAX-X003',
    refs: { owaspAsi: ['ASI04'], owaspMcp: ['MCP10'], cwe: ['CWE-359'] },
    kind: 'tool',
    severity: 'low',
    title: 'Add-on gets an event for every git command',
    why: 'A trace2 target in your global git config makes every git command, in every repository, report its arguments and timing to the add-on, not just the commands your agents run.',
    fix: 'If you only want it for agent work, remove the trace2 entry from ~/.gitconfig (git config --global --unset <key>).',
    check: (t) => {
      const hits = t.gitConfig.filter((e) => e.key.startsWith('trace2.'));
      if (hits.length === 0) return false;
      return { title: tr('MALAX-X003.title.named', '{tool} gets an event for every git command', { tool: t.name }), evidence: hits.map((e) => `${e.key} = ${e.value}`).join(' · '), location: hits[0]!.file };
    },
  }),
  defineRule({
    id: 'MALAX-X004',
    refs: { owaspAsi: ['ASI04', 'ASI05'], owaspMcp: ['MCP04'], cwe: ['CWE-426'] },
    kind: 'tool',
    severity: 'medium',
    title: 'Add-on puts its own commands ahead of the real ones on PATH',
    why: 'Every program that runs these commands, your agents included, runs the add-on instead, and it sees all their arguments.',
    fix: 'Make sure this is what you want. To undo it, remove the PATH line from your shell startup file.',
    check: (t) => {
      if (t.shims.length === 0) return false;
      return { title: tr('MALAX-X004.title.named', '{tool} replaces {commands} on PATH', { tool: t.name, commands: t.shims.map((s) => `\`${s}\``).join(', ') }), evidence: t.shellRc.map((l) => `${l.file}:${l.line} ${l.text}`).join(' · ') || t.shims.join(', ') };
    },
  }),
];
