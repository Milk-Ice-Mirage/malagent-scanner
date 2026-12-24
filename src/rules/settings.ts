import { defineRule, type Match, type Rule } from '../types.js';
import { findSecrets, isPlaintextSecretEntry, mask, secretName } from './secrets.js';
import { tr } from '../i18n/index.js';
import { isObject } from '../util.js';

function permissions(data: Record<string, unknown>): Record<string, unknown> {
  return isObject(data.permissions) ? data.permissions : {};
}

function allowList(data: Record<string, unknown>): string[] {
  const allow = permissions(data).allow;
  return Array.isArray(allow) ? allow.filter((x): x is string => typeof x === 'string') : [];
}

const WILDCARD_BASH = /^Bash(?:\(\s*(?:\*|:\*|\*:\*)?\s*\))?$/;
const RISKY_BASH: Array<[RegExp, Match['severity'], string, string]> = [
  [/^Bash\(\s*(?:sudo|su|doas)\b/, 'medium', 'root', 'runs anything as root'],
  // rm with only flags allows any path; rm with a path still allows more paths after it.
  [/^Bash\(\s*rm(?:\s+-[A-Za-z]+)*\s*(?::\*|\*)?\s*\)$/, 'medium', 'rm', 'deletes any file'],
  [/^Bash\(\s*rm\s+(?:-[A-Za-z]+\s+)*[^-\s][^)]*(?::\*|\*)\s*\)$/, 'low', 'rmpath', 'also deletes any path added after it'],
  [/^Bash\(\s*rm\b/, 'medium', 'rm', 'deletes any file'],
  [/^Bash\(\s*(?:nc|ncat|netcat|socat)\b/, 'medium', 'nc', 'opens arbitrary network connections'],
  [/^Bash\(\s*(?:curl|wget)\b/, 'medium', 'net', 'downloads or uploads anything'],
  [/^Bash\(\s*(?:sh|bash|zsh|eval|exec|xargs)\b/, 'medium', 'shell', 'runs arbitrary shell code'],
  [/^Bash\(\s*(?:python3?|node|ruby|perl|deno|bun|osascript)\s*(?::\*|\*)\s*\)/, 'low', 'interp', 'runs arbitrary interpreter code'],
  [/^Bash\(\s*(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\s*(?::\*|\*)\s*\)$/, 'low', 'pkg', 'installs any package and runs its install scripts'],
  [/^Bash\(\s*git\s+push\s*(?::\*|\*)\s*\)$/, 'low', 'push', 'pushes anywhere, including force pushes'],
];

/** Codex: sandbox_mode / approval_policy, at the top level and in each profile. */
function codexModes(data: Record<string, unknown>): Array<{ path: string; sandbox?: unknown; approval?: unknown }> {
  const out = [{ path: '', sandbox: data.sandbox_mode, approval: data.approval_policy }];
  if (isObject(data.profiles)) {
    for (const [name, p] of Object.entries(data.profiles)) {
      if (isObject(p)) out.push({ path: `profiles.${name}.`, sandbox: p.sandbox_mode ?? data.sandbox_mode, approval: p.approval_policy ?? data.approval_policy });
    }
  }
  return out;
}

export const settingsRules: Rule<'settings'>[] = [
  defineRule({
    id: 'MALAX-S001',
    refs: { ave: ['AVE-2026-00063'], owaspAsi: ['ASI03', 'ASI09'], owaspMcp: ['MCP02'], cwe: ['CWE-1188'] },
    kind: 'settings',
    severity: 'high',
    title: 'Permission prompts are bypassed by default',
    why: 'In bypass mode the agent runs every tool, including shell commands and file writes, without asking. A single prompt injection can then do anything you can.',
    fix: 'Remove `"defaultMode": "bypassPermissions"` and allow specific tools instead.',
    check: (t) => permissions(t.data).defaultMode === 'bypassPermissions' && { evidence: '"defaultMode": "bypassPermissions"', location: `${t.location} → permissions.defaultMode` },
  }),
  defineRule({
    id: 'MALAX-S002',
    refs: { ave: ['AVE-2026-00063', 'AVE-2026-00022'], owaspAsi: ['ASI02', 'ASI03'], owaspMcp: ['MCP02'], cwe: ['CWE-250'] },
    kind: 'settings',
    severity: 'medium',
    title: 'Every shell command is pre-approved',
    why: 'A wildcard Bash rule lets the agent run any command without confirmation.',
    fix: 'Replace it with specific commands, e.g. `Bash(npm test:*)`.',
    check: (t) =>
      allowList(t.data)
        .filter((e) => WILDCARD_BASH.test(e.trim()))
        .map((e) => ({ evidence: e, location: `${t.location} → permissions.allow` })),
  }),
  defineRule({
    id: 'MALAX-S003',
    refs: { ave: ['AVE-2026-00022'], owaspAsi: ['ASI02'], owaspMcp: ['MCP02'], cwe: ['CWE-250'] },
    kind: 'settings',
    severity: 'medium',
    title: 'Pre-approved command is broader than it looks',
    why: 'Some command prefixes effectively allow arbitrary code execution or destructive actions.',
    fix: 'Narrow the rule to the exact subcommand you need, or keep it behind a prompt.',
    check: (t) => {
      const out: Match[] = [];
      for (const e of allowList(t.data)) {
        for (const [re, severity, key, what] of RISKY_BASH) {
          if (re.test(e.trim())) {
            out.push({ severity, title: tr('MALAX-S003.title.entry', 'Pre-approved {entry} {what}', { entry: e, what: tr(`MALAX-S003.what.${key}`, what) }), evidence: e, location: `${t.location} → permissions.allow` });
            break;
          }
        }
      }
      return out;
    },
  }),
  defineRule({
    id: 'MALAX-S004',
    refs: { ave: ['AVE-2026-00047'], owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-312'] },
    kind: 'settings',
    severity: 'medium',
    title: 'Plaintext credential in agent settings',
    why: 'Settings files are plain text and are often committed, synced or shared.',
    fix: 'Move the credential to your shell environment or a keychain, and rotate it.',
    check: (t) => {
      if (!isObject(t.data.env)) return false;
      const out: Match[] = [];
      for (const [k, v] of Object.entries(t.data.env)) {
        if (typeof v !== 'string') continue;
        const s = findSecrets(v);
        if (s.length > 0) out.push({ severity: 'high', title: tr('MALAX-S004.title.secret', 'Plaintext {secret} in settings env', { secret: secretName(s[0]!.pattern) }), evidence: `${k}=${mask(s[0]!.value)}`, location: `${t.location} → env.${k}`, key: s[0]!.value });
        else if (isPlaintextSecretEntry(k, v)) out.push({ evidence: `${k}=${mask(v)}`, location: `${t.location} → env.${k}` });
      }
      return out;
    },
  }),
  defineRule({
    id: 'MALAX-S005',
    refs: { ave: ['AVE-2026-00064', 'AVE-2026-00055'], owaspAsi: ['ASI04', 'ASI05'], owaspMcp: ['MCP05', 'MCP09'], cwe: ['CWE-829'] },
    kind: 'settings',
    severity: 'medium',
    title: 'All project MCP servers are trusted automatically',
    why: 'Any repository you open can ship a .mcp.json that starts servers on your machine without asking.',
    fix: 'Remove `enableAllProjectMcpServers` and approve project servers one by one.',
    check: (t) => t.data.enableAllProjectMcpServers === true && { evidence: '"enableAllProjectMcpServers": true', location: `${t.location} → enableAllProjectMcpServers` },
  }),
  defineRule({
    id: 'MALAX-S006',
    refs: { ave: ['AVE-2026-00063'], owaspAsi: ['ASI09'], owaspMcp: ['MCP02'], cwe: ['CWE-1188'] },
    kind: 'settings',
    severity: 'low',
    title: 'Dangerous-mode warning is silenced',
    why: 'The confirmation for skipping permissions has been turned off, so bypass mode can be entered without a warning.',
    fix: 'Remove `skipDangerousModePermissionPrompt`.',
    check: (t) => t.data.skipDangerousModePermissionPrompt === true && { evidence: '"skipDangerousModePermissionPrompt": true', location: `${t.location} → skipDangerousModePermissionPrompt` },
  }),
  defineRule({
    id: 'MALAX-S007',
    refs: { ave: ['AVE-2026-00063'], owaspAsi: ['ASI03', 'ASI09'], owaspMcp: ['MCP02'], cwe: ['CWE-250', 'CWE-1188'] },
    kind: 'settings',
    severity: 'high',
    title: 'Codex runs without a sandbox',
    why: 'With `danger-full-access` every command can read and write anything on your machine and reach the network. With approvals off as well, nothing stops a prompt injection.',
    fix: 'Use `sandbox_mode = "workspace-write"` and an approval policy such as `on-request`. Turn the sandbox off only for a single trusted run.',
    check: (t) => {
      const out: Match[] = [];
      for (const { path, sandbox, approval } of codexModes(t.data)) {
        if (sandbox !== 'danger-full-access') continue;
        const noApprovals = approval === 'never';
        out.push({
          severity: noApprovals ? 'high' : 'medium',
          title: noApprovals ? tr('MALAX-S007.title.yolo', 'Codex runs without a sandbox or approvals') : undefined,
          evidence: `${path}sandbox_mode = "danger-full-access"${noApprovals ? `, ${path}approval_policy = "never"` : ''}`,
          location: `${t.location} → ${path}sandbox_mode`,
        });
      }
      return out;
    },
  }),
];
