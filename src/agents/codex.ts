import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { parse as parseToml } from 'smol-toml';
import type { AgentAdapter, ScanContext } from '../types.js';
import { exists, isObject, readJson } from '../util.js';
import { addAgentPackage, addHooks, addInstruction, addInstructionDirs, addMcpServers, addPluginContents, isDir, listDir, loc, walk, type Collector } from './common.js';

const AGENT = 'codex';

/** Marketplaces that ship with Codex itself. */
const BUILTIN_MARKETPLACES = new Set(['openai-bundled', 'openai-curated', 'openai-curated-remote', 'openai-primary-runtime']);

/** $CODEX_HOME, or ~/.codex. */
export function codexHome(ctx: ScanContext): string {
  const fromEnv = process.env.CODEX_HOME;
  return fromEnv && ctx.home === process.env.HOME ? fromEnv : join(ctx.home, '.codex');
}

async function readToml(file: string): Promise<Record<string, unknown> | undefined> {
  try {
    const data = parseToml(await readFile(file, 'utf8'));
    return isObject(data) ? data : undefined;
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// Exec-policy rules: prefix_rule(pattern=[...], decision="allow")
// ---------------------------------------------------------------------------

type Token = string | Token[];

/** Parse a Starlark list literal of strings and nested lists, starting at s[i] === '['. */
function parseList(s: string, i: number): [Token[], number] {
  const out: Token[] = [];
  i++;
  while (i < s.length) {
    const ch = s[i]!;
    if (ch === ']') return [out, i + 1];
    if (ch === '[') {
      const [inner, next] = parseList(s, i);
      out.push(inner);
      i = next;
    } else if (ch === '"' || ch === "'") {
      let j = i + 1;
      let str = '';
      while (j < s.length && s[j] !== ch) {
        if (s[j] === '\\' && j + 1 < s.length) {
          const n = s[j + 1]!;
          str += n === 'n' ? '\n' : n === 't' ? '\t' : n;
          j += 2;
        } else str += s[j++];
      }
      out.push(str);
      i = j + 1;
    } else i++;
  }
  return [out, i];
}

/** Expand alternatives: ["git", ["status", "diff"]] → ["git status", "git diff"]. */
function expand(tokens: Token[]): string[] {
  let acc: string[][] = [[]];
  for (const t of tokens) {
    const alts = typeof t === 'string' ? [t] : t.flatMap((x) => (typeof x === 'string' ? [x] : expand(x)));
    acc = acc.flatMap((prefix) => alts.map((a) => [...prefix, a]));
  }
  return acc.map((parts) => parts.join(' '));
}

export interface PrefixRule {
  prefix: string;
  decision: string;
  line: number;
}

/** Codex exec-policy files. A rule matches any command that starts with its pattern. */
export function parsePrefixRules(text: string): PrefixRule[] {
  const out: PrefixRule[] = [];
  for (const m of text.matchAll(/prefix_rule\s*\(/g)) {
    const at = m.index ?? 0;
    const p = text.indexOf('pattern', at);
    const open = p < 0 ? -1 : text.indexOf('[', p);
    if (open < 0) continue;
    const [tokens, end] = parseList(text, open);
    const tail = text.slice(end, text.indexOf(')', end) + 1 || undefined);
    const decision = /decision\s*=\s*["'](\w+)["']/.exec(tail)?.[1] ?? 'allow';
    const line = text.slice(0, at).split('\n').length;
    for (const prefix of expand(tokens)) out.push({ prefix, decision, line });
  }
  return out;
}

// ---------------------------------------------------------------------------

/** The parts of config.toml malax's settings rules look at, plus normalized `env` and `permissions`. */
function settingsData(cfg: Record<string, unknown>): Record<string, unknown> {
  const pick = ['approval_policy', 'sandbox_mode', 'sandbox_workspace_write', 'model_provider', 'model_providers', 'openai_base_url', 'chatgpt_base_url', 'profiles'];
  const data: Record<string, unknown> = {};
  for (const k of pick) if (cfg[k] !== undefined) data[k] = cfg[k];
  const policy = isObject(cfg.shell_environment_policy) ? cfg.shell_environment_policy : {};
  if (isObject(policy.set)) {
    // Set on every shell command Codex runs, not on Codex's own model traffic.
    data.env = policy.set;
    data.envScope = 'shell';
  }
  return data;
}

function addConfig(c: Collector, cfg: Record<string, unknown>, file: string): void {
  c.targets.push({ kind: 'settings', agent: AGENT, data: settingsData(cfg), location: loc(c, file) });

  if (Array.isArray(cfg.notify) && cfg.notify.every((x) => typeof x === 'string')) {
    c.targets.push({ kind: 'command', agent: AGENT, source: 'other', command: (cfg.notify as string[]).join(' '), location: loc(c, file, 'notify') });
  }
  // Hooks may also be declared inline in config.toml; [hooks.state] is bookkeeping.
  if (isObject(cfg.hooks)) {
    const inline = Object.fromEntries(Object.entries(cfg.hooks).filter(([k, v]) => k !== 'state' && Array.isArray(v)));
    addHooks(c, inline, file, 'hooks.');
  }
}

async function addConfigMcp(c: Collector, cfg: Record<string, unknown>, file: string): Promise<void> {
  if (!isObject(cfg.mcp_servers)) return;
  const servers: Record<string, unknown> = {};
  for (const [name, s] of Object.entries(cfg.mcp_servers)) {
    if (!isObject(s) || s.enabled === false) continue;
    servers[name] = { ...s, headers: s.http_headers ?? s.headers, type: s.url ? 'http' : s.type };
  }
  await addMcpServers(c, servers, file, 'mcp_servers.');
}

async function addRules(c: Collector, dir: string): Promise<void> {
  for (const file of await walk(dir, (n) => n.endsWith('.rules'), 1)) {
    let text: string;
    try {
      text = await readFile(file, 'utf8');
    } catch {
      continue;
    }
    // Rules are prefixes, so every allow rule is the Claude Code equivalent of `Bash(<prefix>:*)`.
    const allow = parsePrefixRules(text)
      .filter((r) => r.decision === 'allow')
      .map((r) => `Bash(${r.prefix}:*)`);
    if (allow.length > 0) c.targets.push({ kind: 'settings', agent: AGENT, data: { permissions: { allow } }, location: loc(c, file) });
  }
}

function marketplaceSource(c: Collector, market: string, markets: Record<string, unknown>): string | undefined {
  const m = isObject(markets[market]) ? markets[market] : undefined;
  const src = m && typeof m.source === 'string' ? m.source : undefined;
  const managed = [join(c.ctx.home, '.codex', '.tmp'), join(c.ctx.home, '.cache', 'codex-runtimes')];
  if (BUILTIN_MARKETPLACES.has(market) && (!src || managed.some((d) => src.startsWith(d)))) return `openai:${market}`;
  if (!m) return `marketplace:${market}`;
  if (m.source_type === 'local' && src) return `directory:${src}`;
  if (m.source_type === 'git' && src) return `git:${src}`;
  if (typeof m.url === 'string') return m.url;
  return src ? `${String(m.source_type ?? 'source')}:${src}` : `marketplace:${market}`;
}

/** Newest version directory of a cached plugin. */
async function newestDir(dir: string): Promise<string | undefined> {
  let best: { path: string; mtime: number } | undefined;
  for (const v of await listDir(dir)) {
    const p = join(dir, v);
    try {
      const s = await stat(p);
      if (s.isDirectory() && (!best || s.mtimeMs > best.mtime)) best = { path: p, mtime: s.mtimeMs };
    } catch {
      /* vanished */
    }
  }
  return best?.path;
}

async function addPlugins(c: Collector, cfg: Record<string, unknown>, file: string, root: string): Promise<void> {
  if (!isObject(cfg.plugins)) return;
  const markets = isObject(cfg.marketplaces) ? cfg.marketplaces : {};
  for (const [id, entry] of Object.entries(cfg.plugins)) {
    if (isObject(entry) && entry.enabled === false) continue;
    const at = id.lastIndexOf('@');
    const name = at > 0 ? id.slice(0, at) : id;
    const market = at > 0 ? id.slice(at + 1) : '';
    const installPath = market ? await newestDir(join(root, 'plugins', 'cache', market, name)) : undefined;
    const manifest = installPath ? await readJson<{ version?: unknown }>(join(installPath, '.codex-plugin', 'plugin.json')) : undefined;
    c.targets.push({
      kind: 'plugin',
      agent: AGENT,
      name: id,
      version: typeof manifest?.version === 'string' ? manifest.version : undefined,
      source: market ? marketplaceSource(c, market, markets) : undefined,
      installPath,
      location: loc(c, file, `plugins.'${id}'`),
    });
    if (installPath && (await isDir(installPath))) await addPluginContents(c, installPath, id, '.codex-plugin');
  }
}

async function addSkills(c: Collector, dir: string, origin?: string): Promise<void> {
  // Includes skills/.system/* (Codex's own built-in skills).
  for (const f of await walk(dir, (n) => n === 'SKILL.md', 3)) {
    const parts = f.split('/');
    await addInstruction(c, f, parts[parts.length - 2]!, 'skill', origin);
  }
}

export const codex: AgentAdapter = {
  id: AGENT,
  name: 'OpenAI Codex',

  async detect(ctx) {
    return exists(codexHome(ctx));
  },

  async collect(ctx) {
    const c: Collector = { agent: AGENT, ctx, targets: [] };
    const root = codexHome(ctx);

    // User and project config.
    const configs = [join(root, 'config.toml')];
    if (ctx.cwd !== ctx.home) configs.push(join(ctx.cwd, '.codex', 'config.toml'));
    for (const file of configs) {
      const cfg = await readToml(file);
      if (!cfg) continue;
      addConfig(c, cfg, file);
      await addConfigMcp(c, cfg, file);
      if (file.startsWith(root)) await addPlugins(c, cfg, file, root);
    }

    // hooks.json uses the same shape as Claude Code hooks.
    const hookFiles = [join(root, 'hooks.json')];
    if (ctx.cwd !== ctx.home) hookFiles.push(join(ctx.cwd, '.codex', 'hooks.json'));
    for (const file of hookFiles) {
      const json = await readJson(file);
      if (isObject(json)) addHooks(c, isObject(json.hooks) ? json.hooks : json, file, 'hooks.');
    }

    // Exec-policy allow rules.
    await addRules(c, join(root, 'rules'));

    // Instructions: AGENTS.md, skills, custom prompts.
    for (const f of [join(root, 'AGENTS.md'), join(root, 'AGENTS.override.md'), join(ctx.cwd, 'AGENTS.md')]) {
      await addInstruction(c, f, f.split('/').pop()!, 'memory');
    }
    await addSkills(c, join(root, 'skills'));
    await addSkills(c, join(ctx.home, '.agents', 'skills'));
    if (ctx.cwd !== ctx.home) await addSkills(c, join(ctx.cwd, '.codex', 'skills'));
    for (const f of await walk(join(root, 'prompts'), (n) => n.endsWith('.md'), 1)) {
      await addInstruction(c, f, f.split('/').pop()!.replace(/\.md$/, ''), 'command');
    }
    if (ctx.cwd !== ctx.home) await addInstructionDirs(c, join(ctx.cwd, '.codex'));

    // The Codex CLI itself, for known-vulnerability checks.
    await addAgentPackage(c, { name: '@openai/codex', versionDirs: ['/opt/homebrew/Caskroom/codex', '/usr/local/Caskroom/codex', '/opt/homebrew/Cellar/codex', '/usr/local/Cellar/codex'] });

    // Deduplicate instructions found twice (e.g. cwd === a scanned root).
    const seen = new Set<string>();
    return c.targets.filter((t) => {
      if (t.kind !== 'instruction') return true;
      if (seen.has(t.location)) return false;
      seen.add(t.location);
      return true;
    });
  },

  async traceFiles(ctx) {
    const root = codexHome(ctx);
    const files = [
      // Rollouts: sessions/YYYY/MM/DD/rollout-*.jsonl, often zstd-compressed.
      ...(await walk(join(root, 'sessions'), (n) => /\.jsonl(?:\.zst|\.gz)?$/.test(n), 4)),
      ...(await walk(join(root, 'archived_sessions'), (n) => /\.jsonl(?:\.zst|\.gz)?$/.test(n), 4)),
      ...(await walk(join(root, 'shell_snapshots'), () => true, 1)),
      ...(await walk(join(root, 'log'), (n) => n.endsWith('.log'), 1)),
      // Thread history, logs and app state are SQLite databases.
      ...(await walk(root, (n) => /\.sqlite$/.test(n), 0)),
      ...(await walk(join(root, 'sqlite'), (n) => /\.(?:db|sqlite)$/.test(n), 0)),
    ];
    for (const f of ['history.jsonl', 'session_index.jsonl', 'transcription-history.jsonl', '.codex-global-state.json']) {
      const p = join(root, f);
      if (await exists(p)) files.push(p);
    }
    return files;
  },
};

