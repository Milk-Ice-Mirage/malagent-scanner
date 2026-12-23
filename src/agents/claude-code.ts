import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import semver from 'semver';
import type { AgentAdapter, InstructionTarget, PackageTarget, ScanContext, Target } from '../types.js';
import { exists, isObject, readJson, tildify } from '../util.js';
import { isPinned, parseSpec, runnerPackage } from '../rules/mcp.js';

const AGENT = 'claude-code';
const MAX_INSTRUCTION_BYTES = 1024 * 1024;

interface Collector {
  ctx: ScanContext;
  targets: Target[];
  /** Lazily built index of packages in the npx cache: name → newest version. */
  npxCache?: Map<string, string>;
}

/** ~/.npm/_npx/<hash>/node_modules/<pkg>/package.json → newest version per package. */
async function npxCache(c: Collector): Promise<Map<string, string>> {
  if (c.npxCache) return c.npxCache;
  const index = new Map<string, string>();
  const root = join(c.ctx.home, '.npm', '_npx');
  for (const hash of await listDir(root)) {
    const nm = join(root, hash, 'node_modules');
    for (const entry of await listDir(nm)) {
      const names = entry.startsWith('@') ? (await listDir(join(nm, entry))).map((n) => `${entry}/${n}`) : [entry];
      for (const name of names) {
        const pkg = await readJson<{ name?: string; version?: string }>(join(nm, name, 'package.json'));
        if (!pkg?.version || !semver.valid(pkg.version)) continue;
        const prev = index.get(name);
        if (!prev || semver.gt(pkg.version, prev)) index.set(name, pkg.version);
      }
    }
  }
  c.npxCache = index;
  return index;
}

/** The package an MCP server is launched from, with the best version we can find. */
async function addMcpPackage(c: Collector, command: string, args: string[] | undefined, location: string, origin?: string): Promise<void> {
  const p = runnerPackage(command, args);
  if (!p) return;
  const { name, version } = parseSpec(p.spec);
  const ecosystem = p.runner === 'uvx' ? 'PyPI' : 'npm';
  const target: PackageTarget = { kind: 'package', agent: AGENT, ecosystem, name, role: 'mcp-server', location, origin };
  if (isPinned(version)) {
    target.version = version!.replace(/^v/, '');
    target.versionSource = 'pinned';
  } else if (ecosystem === 'npm') {
    const cached = (await npxCache(c)).get(name);
    if (cached && (!version || semver.satisfies(cached, version))) {
      target.version = cached;
      target.versionSource = 'npx-cache';
    }
  }
  c.targets.push(target);
}

/** Installed Claude Code versions: Homebrew cask, global npm, native installer. */
async function addAgentPackage(c: Collector): Promise<void> {
  const found = new Map<string, string>();
  const caskroom = ['/opt/homebrew/Caskroom/claude-code', '/usr/local/Caskroom/claude-code'];
  for (const dir of caskroom) for (const v of await listDir(dir)) if (semver.valid(v)) found.set(v, join(dir, v));
  const npmRoots = ['/opt/homebrew/lib/node_modules', '/usr/local/lib/node_modules', join(c.ctx.home, '.npm-global', 'lib', 'node_modules'), join(c.ctx.home, '.claude', 'local', 'node_modules')];
  for (const root of npmRoots) {
    const file = join(root, '@anthropic-ai', 'claude-code', 'package.json');
    const pkg = await readJson<{ version?: string }>(file);
    if (pkg?.version && semver.valid(pkg.version)) found.set(pkg.version, file);
  }
  const native = join(c.ctx.home, '.local', 'share', 'claude', 'versions');
  for (const v of await listDir(native)) if (semver.valid(v)) found.set(v, join(native, v));
  for (const [version, where] of found) {
    c.targets.push({ kind: 'package', agent: AGENT, ecosystem: 'npm', name: '@anthropic-ai/claude-code', version, versionSource: 'installed', role: 'agent', location: tildify(where, c.ctx.home) });
  }
}

function loc(c: Collector, file: string, path?: string): string {
  const f = tildify(file, c.ctx.home);
  return path ? `${f} → ${path}` : f;
}

async function listDir(dir: string): Promise<string[]> {
  try {
    return await readdir(dir);
  } catch {
    return [];
  }
}

async function isDir(p: string): Promise<boolean> {
  try {
    return (await stat(p)).isDirectory();
  } catch {
    return false;
  }
}

/** Recursively list files matching a predicate, with a depth limit. */
async function walk(dir: string, match: (name: string) => boolean, depth = 4): Promise<string[]> {
  if (depth < 0) return [];
  const out: string[] = [];
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      out.push(...(await walk(p, match, depth - 1)));
    } else if (e.isFile() && match(e.name)) {
      out.push(p);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------

/** Parse a Claude Code `hooks` object: { Event: [{ matcher, hooks: [{ type, command }] }] }. */
function addHooks(c: Collector, hooks: unknown, file: string, prefix: string, origin?: string): void {
  if (!isObject(hooks)) return;
  for (const [event, groups] of Object.entries(hooks)) {
    if (!Array.isArray(groups)) continue;
    groups.forEach((g, i) => {
      if (!isObject(g) || !Array.isArray(g.hooks)) return;
      g.hooks.forEach((h, j) => {
        if (isObject(h) && typeof h.command === 'string') {
          c.targets.push({ kind: 'command', agent: AGENT, source: 'hook', event, command: h.command, origin, location: loc(c, file, `${prefix}${event}[${i}].hooks[${j}]`) });
        }
      });
    });
  }
}

async function addMcpServers(c: Collector, servers: unknown, file: string, prefix: string, origin?: string): Promise<void> {
  if (!isObject(servers)) return;
  for (const [name, s] of Object.entries(servers)) {
    if (!isObject(s)) continue;
    const location = loc(c, file, `${prefix}${name}`);
    const args = Array.isArray(s.args) ? s.args.filter((a): a is string => typeof a === 'string') : undefined;
    const command = typeof s.command === 'string' ? s.command : undefined;
    c.targets.push({
      kind: 'mcp-server',
      agent: AGENT,
      name,
      command,
      args,
      env: isObject(s.env) ? s.env : undefined,
      url: typeof s.url === 'string' ? s.url : undefined,
      headers: isObject(s.headers) ? s.headers : undefined,
      transport: typeof s.type === 'string' ? s.type : undefined,
      origin,
      location,
    });
    if (command) {
      c.targets.push({ kind: 'command', agent: AGENT, source: 'mcp', command: [command, ...(args ?? [])].join(' '), origin, location });
      await addMcpPackage(c, command, args, location, origin);
    }
  }
}

async function addSettingsFile(c: Collector, file: string): Promise<void> {
  const data = await readJson(file);
  if (!isObject(data)) return;
  c.targets.push({ kind: 'settings', agent: AGENT, data, location: loc(c, file) });
  addHooks(c, data.hooks, file, 'hooks.');
  if (isObject(data.statusLine) && typeof data.statusLine.command === 'string') {
    c.targets.push({ kind: 'command', agent: AGENT, source: 'statusline', command: data.statusLine.command, location: loc(c, file, 'statusLine.command') });
  }
  for (const helper of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport']) {
    if (typeof data[helper] === 'string') {
      c.targets.push({ kind: 'command', agent: AGENT, source: 'other', command: data[helper] as string, location: loc(c, file, helper) });
    }
  }
}

async function addInstruction(c: Collector, file: string, name: string, type: InstructionTarget['type'], origin?: string): Promise<void> {
  try {
    const s = await stat(file);
    if (!s.isFile() || s.size > MAX_INSTRUCTION_BYTES) return;
    const text = await readFile(file, 'utf8');
    c.targets.push({ kind: 'instruction', agent: AGENT, name, type, text, origin, location: loc(c, file) });
  } catch {
    /* unreadable: skip */
  }
}

/** Skills, slash commands and sub-agents under a .claude-style root (user, project or plugin). */
async function addInstructionDirs(c: Collector, root: string, origin?: string): Promise<void> {
  const skillsDir = join(root, 'skills');
  for (const skill of await listDir(skillsDir)) {
    const f = join(skillsDir, skill, 'SKILL.md');
    if (await exists(f)) await addInstruction(c, f, skill, 'skill', origin);
  }
  for (const f of await walk(join(root, 'commands'), (n) => n.endsWith('.md'))) {
    await addInstruction(c, f, f.split('/').pop()!.replace(/\.md$/, ''), 'command', origin);
  }
  for (const f of await walk(join(root, 'agents'), (n) => n.endsWith('.md'), 2)) {
    await addInstruction(c, f, f.split('/').pop()!.replace(/\.md$/, ''), 'agent', origin);
  }
}

function marketplaceSource(m: unknown): string | undefined {
  if (!isObject(m) || !isObject(m.source)) return undefined;
  const s = m.source;
  if (s.source === 'github' && typeof s.repo === 'string') return `github:${s.repo}`;
  if (s.source === 'directory' && typeof s.path === 'string') return `directory:${s.path}`;
  if (s.source === 'git' && typeof s.url === 'string') return `git:${s.url}`;
  if (typeof s.source === 'string') return s.source;
  return undefined;
}

async function addPlugins(c: Collector, claudeDir: string): Promise<void> {
  const pluginsDir = join(claudeDir, 'plugins');
  const installed = await readJson(join(pluginsDir, 'installed_plugins.json'));
  const markets = (await readJson(join(pluginsDir, 'known_marketplaces.json'))) ?? {};
  if (!isObject(installed) || !isObject(installed.plugins)) return;

  for (const [id, installs] of Object.entries(installed.plugins)) {
    const market = id.includes('@') ? id.slice(id.lastIndexOf('@') + 1) : undefined;
    const source = market && isObject(markets) ? marketplaceSource(markets[market]) : undefined;
    const list = Array.isArray(installs) ? installs : [installs];
    for (const inst of list) {
      if (!isObject(inst)) continue;
      const installPath = typeof inst.installPath === 'string' ? inst.installPath : undefined;
      if (typeof inst.package === 'string' && typeof inst.version === 'string' && semver.valid(inst.version)) {
        c.targets.push({ kind: 'package', agent: AGENT, ecosystem: 'npm', name: inst.package, version: inst.version, versionSource: 'manifest', role: 'plugin', origin: id, location: loc(c, join(pluginsDir, 'installed_plugins.json'), `plugins.${id}`) });
      }
      c.targets.push({
        kind: 'plugin',
        agent: AGENT,
        name: id,
        version: typeof inst.version === 'string' ? inst.version : undefined,
        source,
        installPath,
        location: loc(c, join(pluginsDir, 'installed_plugins.json'), `plugins.${id}`),
      });
      if (installPath && (await isDir(installPath))) await addPluginContents(c, installPath, id);
    }
  }
}

/** Hooks, MCP servers and instructions shipped inside a plugin. */
async function addPluginContents(c: Collector, root: string, origin: string): Promise<void> {
  const manifest = await readJson(join(root, '.claude-plugin', 'plugin.json'));
  const hooksFile = join(root, 'hooks', 'hooks.json');
  const hooksJson = await readJson(hooksFile);
  if (isObject(hooksJson)) addHooks(c, isObject(hooksJson.hooks) ? hooksJson.hooks : hooksJson, hooksFile, 'hooks.', origin);
  if (isObject(manifest) && isObject(manifest.hooks)) addHooks(c, manifest.hooks, join(root, '.claude-plugin', 'plugin.json'), 'hooks.', origin);

  const mcpFile = join(root, '.mcp.json');
  const mcpJson = await readJson(mcpFile);
  if (isObject(mcpJson)) await addMcpServers(c, isObject(mcpJson.mcpServers) ? mcpJson.mcpServers : mcpJson, mcpFile, 'mcpServers.', origin);
  if (isObject(manifest) && isObject(manifest.mcpServers)) await addMcpServers(c, manifest.mcpServers, join(root, '.claude-plugin', 'plugin.json'), 'mcpServers.', origin);

  await addInstructionDirs(c, root, origin);
}

export const claudeCode: AgentAdapter = {
  id: AGENT,
  name: 'Claude Code',

  async detect(ctx) {
    return (await exists(join(ctx.home, '.claude'))) || (await exists(join(ctx.home, '.claude.json')));
  },

  async collect(ctx) {
    const c: Collector = { ctx, targets: [] };
    const claudeDir = join(ctx.home, '.claude');

    // Settings, hooks, permissions — managed, user and project scope.
    const settingsFiles = [
      '/Library/Application Support/ClaudeCode/managed-settings.json',
      '/etc/claude-code/managed-settings.json',
      join(claudeDir, 'settings.json'),
      join(claudeDir, 'settings.local.json'),
      join(ctx.cwd, '.claude', 'settings.json'),
      join(ctx.cwd, '.claude', 'settings.local.json'),
    ];
    for (const f of new Set(settingsFiles)) await addSettingsFile(c, f);

    // MCP servers — user and local scope live in ~/.claude.json, project scope in .mcp.json.
    const claudeJsonFile = join(ctx.home, '.claude.json');
    const claudeJson = await readJson(claudeJsonFile);
    if (isObject(claudeJson)) {
      await addMcpServers(c, claudeJson.mcpServers, claudeJsonFile, 'mcpServers.');
      if (isObject(claudeJson.projects)) {
        for (const [project, cfg] of Object.entries(claudeJson.projects)) {
          if (isObject(cfg)) await addMcpServers(c, cfg.mcpServers, claudeJsonFile, `projects["${tildify(project, ctx.home)}"].mcpServers.`);
        }
      }
    }
    const projectMcp = join(ctx.cwd, '.mcp.json');
    const projectMcpJson = await readJson(projectMcp);
    if (isObject(projectMcpJson)) await addMcpServers(c, projectMcpJson.mcpServers, projectMcp, 'mcpServers.');

    // Instructions — user and project scope, plus memory files.
    await addInstructionDirs(c, claudeDir);
    if (ctx.cwd !== ctx.home) await addInstructionDirs(c, join(ctx.cwd, '.claude'));
    await addInstruction(c, join(claudeDir, 'CLAUDE.md'), 'CLAUDE.md', 'memory');
    await addInstruction(c, join(ctx.cwd, 'CLAUDE.md'), 'CLAUDE.md', 'memory');

    // Plugins and everything they ship.
    await addPlugins(c, claudeDir);

    // Claude Code itself, for known-vulnerability checks.
    await addAgentPackage(c);

    return c.targets;
  },

  async traceFiles(ctx) {
    const claudeDir = join(ctx.home, '.claude');
    const files = [
      ...(await walk(join(claudeDir, 'projects'), (n) => n.endsWith('.jsonl'), 3)),
      ...(await walk(join(claudeDir, 'shell-snapshots'), () => true, 1)),
      ...(await walk(join(claudeDir, 'paste-cache'), () => true, 1)),
      ...(await walk(join(claudeDir, 'debug'), (n) => n.endsWith('.txt') || n.endsWith('.log'), 1)),
    ];
    const history = join(claudeDir, 'history.jsonl');
    if (await exists(history)) files.push(history);
    return files;
  },
};
