import { join } from 'node:path';
import semver from 'semver';
import type { AgentAdapter } from '../types.js';
import { exists, isObject, readJson, tildify } from '../util.js';
import { addAgentPackage, addHooks, addInstruction, addInstructionDirs, addMcpServers, addPluginContents, isDir, loc, walk, type Collector } from './common.js';

const AGENT = 'claude-code';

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

export const claudeCode: AgentAdapter = {
  id: AGENT,
  name: 'Claude Code',

  async detect(ctx) {
    return (await exists(join(ctx.home, '.claude'))) || (await exists(join(ctx.home, '.claude.json')));
  },

  async collect(ctx) {
    const c: Collector = { agent: AGENT, ctx, targets: [] };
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
    await addAgentPackage(c, {
      name: '@anthropic-ai/claude-code',
      versionDirs: ['/opt/homebrew/Caskroom/claude-code', '/usr/local/Caskroom/claude-code', join(ctx.home, '.local', 'share', 'claude', 'versions')],
      npmRoots: [join(ctx.home, '.claude', 'local', 'node_modules')],
    });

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
