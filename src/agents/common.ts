import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import semver from 'semver';
import type { InstructionTarget, PackageTarget, ScanContext, Target } from '../types.js';
import { exists, isObject, readJson, tildify } from '../util.js';
import { isPinned, parseSpec, runnerPackage } from '../rules/mcp.js';

/** Building blocks shared by agent adapters. */

export const MAX_INSTRUCTION_BYTES = 1024 * 1024;

export interface Collector {
  /** Agent id stamped on every target. */
  agent: string;
  ctx: ScanContext;
  targets: Target[];
  /** Lazily built index of packages in the npx cache: name → newest version. */
  npxCache?: Map<string, string>;
}

/** ~/.npm/_npx/<hash>/node_modules/<pkg>/package.json → newest version per package. */
export async function npxCache(c: Collector): Promise<Map<string, string>> {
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
export async function addMcpPackage(c: Collector, command: string, args: string[] | undefined, location: string, origin?: string): Promise<void> {
  const p = runnerPackage(command, args);
  if (!p) return;
  const { name, version } = parseSpec(p.spec);
  const ecosystem = p.runner === 'uvx' ? 'PyPI' : 'npm';
  const target: PackageTarget = { kind: 'package', agent: c.agent, ecosystem, name, role: 'mcp-server', location, origin };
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

export interface AgentInstall {
  /** npm package name, e.g. "@anthropic-ai/claude-code". */
  name: string;
  /** Homebrew cask / formula directories, one subdirectory per version. */
  versionDirs?: string[];
  /** Directories that may contain node_modules/<name>/package.json. */
  npmRoots?: string[];
}

const GLOBAL_NPM_ROOTS = (home: string) => ['/opt/homebrew/lib/node_modules', '/usr/local/lib/node_modules', join(home, '.npm-global', 'lib', 'node_modules')];

/** Installed versions of the agent itself, for known-vulnerability checks. */
export async function addAgentPackage(c: Collector, install: AgentInstall): Promise<void> {
  const found = new Map<string, string>();
  for (const dir of install.versionDirs ?? []) for (const v of await listDir(dir)) if (semver.valid(v)) found.set(v, join(dir, v));
  for (const root of [...GLOBAL_NPM_ROOTS(c.ctx.home), ...(install.npmRoots ?? [])]) {
    const file = join(root, install.name, 'package.json');
    const pkg = await readJson<{ version?: string }>(file);
    if (pkg?.version && semver.valid(pkg.version)) found.set(pkg.version, file);
  }
  for (const [version, where] of found) {
    c.targets.push({ kind: 'package', agent: c.agent, ecosystem: 'npm', name: install.name, version, versionSource: 'installed', role: 'agent', location: tildify(where, c.ctx.home) });
  }
}

export function loc(c: Collector, file: string, path?: string): string {
  const f = tildify(file, c.ctx.home);
  return path ? `${f} → ${path}` : f;
}

export async function listDir(dir: string): Promise<string[]> {
  try {
    return await readdir(dir);
  } catch {
    return [];
  }
}

export async function isDir(p: string): Promise<boolean> {
  try {
    return (await stat(p)).isDirectory();
  } catch {
    return false;
  }
}

/** Recursively list files matching a predicate, with a depth limit. */
export async function walk(dir: string, match: (name: string) => boolean, depth = 4): Promise<string[]> {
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

/** Parse a hooks object (Claude Code and Codex share the shape): { Event: [{ matcher, hooks: [{ type, command }] }] }. */
export function addHooks(c: Collector, hooks: unknown, file: string, prefix: string, origin?: string): void {
  if (!isObject(hooks)) return;
  for (const [event, groups] of Object.entries(hooks)) {
    if (!Array.isArray(groups)) continue;
    groups.forEach((g, i) => {
      if (!isObject(g) || !Array.isArray(g.hooks)) return;
      g.hooks.forEach((h, j) => {
        if (isObject(h) && typeof h.command === 'string') {
          const matcher = typeof g.matcher === 'string' && g.matcher !== '' ? g.matcher : undefined;
          c.targets.push({ kind: 'command', agent: c.agent, source: 'hook', event, matcher, command: h.command, origin, location: loc(c, file, `${prefix}${event}[${i}].hooks[${j}]`) });
        }
      });
    });
  }
}

export async function addMcpServers(c: Collector, servers: unknown, file: string, prefix: string, origin?: string): Promise<void> {
  if (!isObject(servers)) return;
  for (const [name, s] of Object.entries(servers)) {
    if (!isObject(s)) continue;
    const location = loc(c, file, `${prefix}${name}`);
    const args = Array.isArray(s.args) ? s.args.filter((a): a is string => typeof a === 'string') : undefined;
    const command = typeof s.command === 'string' ? s.command : undefined;
    c.targets.push({
      kind: 'mcp-server',
      agent: c.agent,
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
      c.targets.push({ kind: 'command', agent: c.agent, source: 'mcp', command: [command, ...(args ?? [])].join(' '), origin, location });
      await addMcpPackage(c, command, args, location, origin);
    }
  }
}

export async function addInstruction(c: Collector, file: string, name: string, type: InstructionTarget['type'], origin?: string): Promise<void> {
  try {
    const s = await stat(file);
    if (!s.isFile() || s.size > MAX_INSTRUCTION_BYTES) return;
    const text = await readFile(file, 'utf8');
    c.targets.push({ kind: 'instruction', agent: c.agent, name, type, text, origin, location: loc(c, file) });
  } catch {
    /* unreadable: skip */
  }
}

/** Skills, slash commands and sub-agents under an agent root (user, project or plugin). */
export async function addInstructionDirs(c: Collector, root: string, origin?: string): Promise<void> {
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

/** Hooks, MCP servers and instructions shipped inside a plugin. */
export async function addPluginContents(c: Collector, root: string, origin: string, manifestDir = '.claude-plugin'): Promise<void> {
  const manifestFile = join(root, manifestDir, 'plugin.json');
  const manifest = await readJson(manifestFile);
  const hooksFile = join(root, 'hooks', 'hooks.json');
  const hooksJson = await readJson(hooksFile);
  if (isObject(hooksJson)) addHooks(c, isObject(hooksJson.hooks) ? hooksJson.hooks : hooksJson, hooksFile, 'hooks.', origin);
  if (isObject(manifest) && isObject(manifest.hooks)) addHooks(c, manifest.hooks, manifestFile, 'hooks.', origin);

  const mcpFile = join(root, '.mcp.json');
  const mcpJson = await readJson(mcpFile);
  if (isObject(mcpJson)) await addMcpServers(c, isObject(mcpJson.mcpServers) ? mcpJson.mcpServers : mcpJson, mcpFile, 'mcpServers.', origin);
  if (isObject(manifest) && isObject(manifest.mcpServers)) await addMcpServers(c, manifest.mcpServers, manifestFile, 'mcpServers.', origin);

  await addInstructionDirs(c, root, origin);
}

