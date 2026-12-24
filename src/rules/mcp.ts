import { defineRule, type Match, type McpServerTarget, type Rule } from '../types.js';
import { findSecrets, isPlaintextSecretEntry, mask, secretName } from './secrets.js';
import { tr } from '../i18n/index.js';
import { isObject } from '../util.js';

const RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx']);
const DLX_RUNNERS = new Set(['pnpm', 'yarn', 'bun']);

/** Well-known MCP packages, used to flag lookalike (typosquatted) names. */
export const KNOWN_MCP_PACKAGES = [
  '@modelcontextprotocol/server-filesystem',
  '@modelcontextprotocol/server-github',
  '@modelcontextprotocol/server-memory',
  '@modelcontextprotocol/server-everything',
  '@modelcontextprotocol/server-sequential-thinking',
  '@modelcontextprotocol/server-puppeteer',
  '@modelcontextprotocol/server-brave-search',
  '@modelcontextprotocol/server-postgres',
  '@modelcontextprotocol/server-slack',
  '@modelcontextprotocol/server-gdrive',
  '@playwright/mcp',
  '@upstash/context7-mcp',
  '@notionhq/notion-mcp-server',
  'mcp-remote',
  'chrome-devtools-mcp',
  'figma-developer-mcp',
  'mcp-server-fetch',
  'mcp-server-git',
  'mcp-server-time',
];

function basename(cmd: string): string {
  return cmd.split(/[\\/]/).pop()!.replace(/\.(cmd|exe)$/i, '');
}

/**
 * Extract the package spec an npx/uvx-style runner will fetch, if any.
 * Returns undefined when the server is not launched through a package runner.
 */
export function runnerPackage(command: string | undefined, args: string[] = []): { runner: string; spec: string } | undefined {
  if (!command) return undefined;
  const parts = [...command.trim().split(/\s+/), ...args];
  let runner = basename(parts[0] ?? '');
  let rest = parts.slice(1);
  if (DLX_RUNNERS.has(runner) && (rest[0] === 'dlx' || rest[0] === 'x')) {
    runner = `${runner} ${rest[0]}`;
    rest = rest.slice(1);
  } else if (!RUNNERS.has(runner)) {
    return undefined;
  }
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (a === '--from' || a === '-p' || a === '--package') return rest[i + 1] ? { runner, spec: rest[i + 1]! } : undefined;
    if (a.startsWith('--package=')) return { runner, spec: a.slice('--package='.length) };
    if (a.startsWith('-')) continue;
    return { runner, spec: a };
  }
  return undefined;
}

/** Split "pkg@1.2.3", "@scope/pkg@^1", "pkg==1.0" into name and version. */
export function parseSpec(spec: string): { name: string; version?: string } {
  const py = spec.match(/^([A-Za-z0-9_.\-[\]]+)\s*(?:==|>=|~=|<=)\s*(.+)$/);
  if (py) return { name: py[1]!, version: py[2] };
  const at = spec.lastIndexOf('@');
  if (at > 0) return { name: spec.slice(0, at), version: spec.slice(at + 1) };
  return { name: spec };
}

export function isPinned(version: string | undefined): boolean {
  if (!version) return false;
  return /^v?\d+\.\d+\.\d+(?:[-+][\w.]+)?$/.test(version.trim());
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0]!;
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j]!;
      prev[j] = Math.min(prev[j]! + 1, prev[j - 1]! + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = tmp;
    }
  }
  return prev[b.length]!;
}

export function lookalikeOf(name: string): string | undefined {
  if (KNOWN_MCP_PACKAGES.includes(name)) return undefined;
  for (const known of KNOWN_MCP_PACKAGES) {
    const d = levenshtein(name, known);
    if (d > 0 && d <= 2) return known;
  }
  return undefined;
}

function secretEntries(obj: Record<string, unknown> | undefined, field: string, t: McpServerTarget): Match[] {
  if (!isObject(obj)) return [];
  const out: Match[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v !== 'string') continue;
    const strong = findSecrets(v);
    if (strong.length > 0) {
      out.push({ severity: 'high', title: tr('MALAX-M003.title.secret', 'Plaintext {secret} in MCP server "{server}" {field}', { secret: secretName(strong[0]!.pattern), server: t.name, field }), evidence: `${k}=${mask(strong[0]!.value)}`, location: `${t.location}.${field}.${k}`, key: strong[0]!.value });
    } else if (isPlaintextSecretEntry(k, v.replace(/^Bearer\s+/i, ''))) {
      out.push({ evidence: `${k}=${mask(v)}`, location: `${t.location}.${field}.${k}` });
    }
  }
  return out;
}

export const mcpRules: Rule<'mcp-server'>[] = [
  defineRule({
    id: 'MALAX-M001',
    refs: { ave: ['AVE-2026-00062'], owaspAsi: ['ASI04'], owaspMcp: ['MCP04'], cwe: ['CWE-829'] },
    kind: 'mcp-server',
    severity: 'medium',
    title: 'MCP server runs an unpinned package',
    why: 'Without a pinned version, every launch fetches whatever the registry serves now. A compromised or hijacked release runs on your machine automatically.',
    fix: 'Pin an exact version, e.g. `npx -y some-mcp@1.4.2`, and update deliberately.',
    check: (t) => {
      const p = runnerPackage(t.command, t.args);
      if (!p) return false;
      const { name, version } = parseSpec(p.spec);
      if (isPinned(version)) return false;
      return { title: tr('MALAX-M001.title.pkg', 'MCP server "{server}" runs unpinned package {pkg}', { server: t.name, pkg: `${name}${version ? `@${version}` : ''}` }), evidence: `${p.runner} ${p.spec}` };
    },
  }),
  defineRule({
    id: 'MALAX-M002',
    refs: { ave: ['AVE-2026-00066', 'AVE-2026-00017'], owaspAsi: ['ASI04'], owaspMcp: ['MCP04', 'MCP09'], cwe: ['CWE-1357'] },
    kind: 'mcp-server',
    severity: 'medium',
    title: 'MCP server package looks like a typosquat',
    why: 'Attackers publish packages with names one or two characters away from popular ones, hoping for a typo.',
    fix: 'Double-check the package name against the official source before running it.',
    check: (t) => {
      const p = runnerPackage(t.command, t.args);
      if (!p) return false;
      const { name } = parseSpec(p.spec);
      const known = lookalikeOf(name);
      return known ? { severity: 'high', title: tr('MALAX-M002.title.pkg', 'MCP package "{pkg}" looks like "{known}"', { pkg: name, known }), evidence: p.spec } : false;
    },
  }),
  defineRule({
    id: 'MALAX-M003',
    refs: { ave: ['AVE-2026-00047'], owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-312', 'CWE-798'] },
    kind: 'mcp-server',
    severity: 'medium',
    title: 'Plaintext credential in MCP server config',
    why: 'MCP configs are plain-text files that get copied, synced and shared. Credentials in them leak easily.',
    fix: 'Reference an environment variable (e.g. "${GITHUB_TOKEN}") instead, and rotate the exposed credential.',
    check: (t) => {
      const out = [...secretEntries(t.env, 'env', t), ...secretEntries(t.headers, 'headers', t)];
      for (const a of t.args ?? []) {
        const s = findSecrets(a);
        if (s.length > 0) out.push({ severity: 'high', title: tr('MALAX-M003.title.secret', 'Plaintext {secret} in MCP server "{server}" {field}', { secret: secretName(s[0]!.pattern), server: t.name, field: 'args' }), evidence: mask(s[0]!.value), key: s[0]!.value });
      }
      if (t.url) {
        const s = findSecrets(t.url);
        if (s.length > 0 || /[?&](?:token|key|api_key|apikey|secret)=[^&]{8,}/i.test(t.url)) {
          out.push({ title: tr('MALAX-M003.title.url', 'Credential in MCP server "{server}" URL', { server: t.name }), evidence: t.url.replace(/([?&](?:token|key|api_key|apikey|secret)=)[^&]+/gi, '$1…') });
        }
      }
      return out;
    },
  }),
  defineRule({
    id: 'MALAX-M004',
    refs: { owaspAsi: ['ASI07'], owaspMcp: ['MCP07'], cwe: ['CWE-319'] },
    kind: 'mcp-server',
    severity: 'medium',
    title: 'Remote MCP server over plain HTTP',
    why: 'Traffic to the server, including tool calls, results and any auth headers, can be read or modified on the network.',
    fix: 'Use an https:// URL.',
    check: (t) => {
      if (!t.url || !/^http:\/\//i.test(t.url)) return false;
      const host = t.url.replace(/^http:\/\//i, '').split(/[/:?#]/)[0]!.toLowerCase();
      if (['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0'].includes(host)) return false;
      return { title: tr('MALAX-M004.title.server', 'MCP server "{server}" uses plain HTTP', { server: t.name }), evidence: t.url };
    },
  }),
];
