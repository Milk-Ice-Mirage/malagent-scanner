import { execFile } from 'node:child_process';
import { closeSync, existsSync, openSync, readSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { AgentAdapter, CommandTarget, InstructionTarget, MalaxPlugin, ScanContext, Target, ToolTarget } from './types.js';
import { commandRules, worldWritableUses } from './rules/commands.js';
import { maskAll } from './rules/secrets.js';
import { truncate } from './util.js';

/**
 * The inventory report (`malax report`): what is wired into each agent, and what it does.
 * Unlike a scan it lists everything, not only problems: every hook with the behaviors malax
 * can see in its command and in the script it runs, every MCP server, and the footprint
 * of add-ons such as Git AI. Read-only; nothing is executed.
 */

/** What a command does, as far as its text (and the script it runs) shows. */
export type Behavior =
  | 'remote-script'
  | 'obfuscated'
  | 'reads-credentials'
  | 'uploads'
  | 'network'
  | 'env-dump'
  | 'writes-tmp'
  | 'runs-from-tmp'
  | 'writes-files'
  | 'persistence'
  | 'deletes'
  | 'hardcoded-credential'
  | 'background'
  | 'runs-agent';

const RULE_BEHAVIOR: Record<string, Behavior> = {
  'MALAX-C001': 'remote-script',
  'MALAX-C002': 'obfuscated',
  'MALAX-C003': 'reads-credentials',
  'MALAX-C004': 'uploads',
  'MALAX-C005': 'env-dump',
  'MALAX-C007': 'deletes',
  'MALAX-C008': 'hardcoded-credential',
};

const NET = /\b(?:curl|wget|nc|ncat|netcat|socat|telnet|fetch\(|axios|requests\.(?:get|post)|urllib|http\.request|https?\.request)\b|https?:\/\//;
const BACKGROUND = /\bnohup\b|\bdisown\b|\bsetsid\b|(?<![&>|0-9])&(?![&>])\s*(?:$|[;)\n]|\w)/m;
const RUNS_AGENT = /\b(?:claude\s+(?:-p|--print)\b|codex\s+exec\b|cursor-agent\b|gemini\s+-p\b)/;

/** Behaviors visible in a command or script text. */
export function behaviors(text: string): Behavior[] {
  const out = new Set<Behavior>();
  const target: CommandTarget = { kind: 'command', agent: 'inventory', source: 'hook', command: text, location: '' };
  for (const rule of commandRules) {
    let m;
    try {
      m = rule.check(target);
    } catch {
      continue;
    }
    if (!m) continue;
    const match = Array.isArray(m) ? m[0] : m === true ? {} : m;
    if (rule.id === 'MALAX-C006') out.add(worldWritableUses(text).includes('run') ? 'runs-from-tmp' : 'writes-tmp');
    else if (rule.id === 'MALAX-C009') out.add(match?.severity === 'high' ? 'persistence' : 'writes-files');
    else if (RULE_BEHAVIOR[rule.id]) out.add(RULE_BEHAVIOR[rule.id]!);
  }
  if (NET.test(text) && !out.has('uploads') && !out.has('remote-script')) out.add('network');
  if (BACKGROUND.test(text)) out.add('background');
  if (RUNS_AGENT.test(text)) out.add('runs-agent');
  return [...out];
}

export interface Executable {
  /** As written, e.g. "${CLAUDE_PLUGIN_ROOT}/hooks/start.sh". */
  path: string;
  /** script: text malax read; binary: compiled, a black box; missing: not found. */
  type: 'script' | 'binary' | 'missing';
  bytes?: number;
  /** For scripts: what the script itself does. */
  does?: Behavior[];
  /** For binaries on macOS: who signed it, read with `codesign -dv` (the program is not run). */
  signer?: Signer;
}

export interface Signer {
  /** "Developer ID Application: Example Inc (TEAMID)"; undefined when ad-hoc or unsigned. */
  authority?: string;
  teamId?: string;
  identifier?: string;
  status: 'signed' | 'adhoc' | 'unsigned';
}

/** Code signature of a macOS binary. Reads the signature only; never runs the binary. */
export function codeSigner(file: string): Promise<Signer | undefined> {
  if (process.platform !== 'darwin') return Promise.resolve(undefined);
  return new Promise((resolve) => {
    execFile('codesign', ['-dv', '--verbose=2', file], { timeout: 5000 }, (err, stdout, stderr) => {
      const text = `${stdout}${stderr}`;
      if (/code object is not signed/i.test(text)) return resolve({ status: 'unsigned' });
      if (err && !/Identifier=/.test(text)) return resolve(undefined);
      const get = (k: string) => new RegExp(`^${k}=(.*)$`, 'm').exec(text)?.[1]?.trim();
      const adhoc = /Signature=adhoc/.test(text);
      const team = get('TeamIdentifier');
      resolve({
        status: adhoc ? 'adhoc' : 'signed',
        authority: get('Authority'),
        identifier: get('Identifier'),
        ...(team && team !== 'not set' ? { teamId: team } : {}),
      });
    });
  });
}

const INTERPRETERS = new Set(['bash', 'sh', 'zsh', 'dash', 'node', 'python', 'python3', 'deno', 'bun', 'ruby', 'perl', 'tsx', 'ts-node', 'osascript', 'pwsh']);
const PREFIXES = new Set(['nohup', 'exec', 'time', 'sudo', 'env', 'command', 'builtin', 'nice', 'caffeinate']);

/** Paths of programs and scripts a command runs, with variables it can resolve expanded. */
export function executables(cmd: string, vars: Record<string, string>): string[] {
  const out: string[] = [];
  // An unquoted path with spaces, as written in some managed settings.
  if (/^\//.test(cmd.trim()) && existsSync(cmd.trim())) return [cmd.trim()];
  const expand = (s: string) =>
    s
      .replace(/^["']|["']$/g, '')
      .replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (m, a, b) => vars[a ?? b] ?? m)
      .replace(/^~(?=\/)/, vars.HOME ?? '~');
  for (const raw of cmd.split(/\|\||&&|;;|[;|&\n]|\$\(|`/)) {
    // Drop a `case` pattern ("*/x)", "\"\")") and shell keywords in front of the command.
    const segment = raw.replace(/^\s*(?:case\b[^]*?\bin\b)?\s*(?:[^\s()]*\)\s*)?(?:(?:if|then|else|elif|do|while|until|!|\{|\()\s+)*/, '');
    const tokens = segment.match(/"[^"]*"|'[^']*'|\S+/g) ?? [];
    let i = 0;
    while (i < tokens.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i]!) || PREFIXES.has(tokens[i]!))) i++;
    let prog = tokens[i];
    if (!prog || /^(?:esac|fi|done|\}|\)|:|true|false|echo|printf|cat|test|\[)$/.test(prog)) continue;
    const base = expand(prog).split('/').pop()!;
    if (INTERPRETERS.has(base)) {
      let j = i + 1;
      while (j < tokens.length && tokens[j]!.startsWith('-')) j += /^-(?:c|e|m)$/.test(tokens[j]!) ? 2 : 1;
      if (j < tokens.length && !/^-(?:c|e)$/.test(tokens[j - 1] ?? '')) {
        i = j;
        prog = tokens[j];
      } else continue;
    }
    let p = expand(prog!);
    // An unquoted path with spaces ("…/Codex Computer Use.app/…/client turn-ended"): grow it until it names a file.
    for (let k = i + 1; !existsSync(p) && k < Math.min(tokens.length, i + 8); k++) {
      const longer = `${p} ${expand(tokens[k]!)}`;
      if (existsSync(longer)) {
        p = longer;
        break;
      }
      const prefix = tokens.slice(i, k + 1).map(expand).join(' ');
      if (existsSync(prefix)) {
        p = prefix;
        break;
      }
    }
    if (p.includes('/') && !p.includes('$') && !/[*?)(]|^[<>]/.test(p)) out.push(p);
  }
  return [...new Set(out)];
}

const MAGIC = [Buffer.from([0xfe, 0xed, 0xfa, 0xce]), Buffer.from([0xfe, 0xed, 0xfa, 0xcf]), Buffer.from([0xce, 0xfa, 0xed, 0xfe]), Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), Buffer.from([0xca, 0xfe, 0xba, 0xbe]), Buffer.from([0x7f, 0x45, 0x4c, 0x46])];

export function isBinary(file: string): boolean {
  let fd: number | undefined;
  try {
    fd = openSync(file, 'r');
    const head = Buffer.alloc(512);
    const n = readSync(fd, head, 0, 512, 0);
    if (MAGIC.some((m) => head.subarray(0, 4).equals(m)) || (head[0] === 0x4d && head[1] === 0x5a)) return true;
    return head.subarray(0, n).includes(0);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

const MAX_SCRIPT = 512 * 1024;
const signers = new Map<string, Promise<Signer | undefined>>();
const signerCache = (path: string) => {
  let p = signers.get(path);
  if (!p) signers.set(path, (p = codeSigner(path)));
  return p;
};

/** Look at what a command runs: read scripts (one level deep), and note binaries as black boxes. */
export async function inspect(cmd: string, vars: Record<string, string>): Promise<Executable[]> {
  const out: Executable[] = [];
  for (const path of executables(cmd, vars)) {
    let st;
    try {
      st = await stat(path);
    } catch {
      out.push({ path, type: 'missing' });
      continue;
    }
    if (!st.isFile()) continue;
    if (isBinary(path)) {
      const signer = await signerCache(path);
      out.push({ path, type: 'binary', bytes: st.size, ...(signer ? { signer } : {}) });
      continue;
    }
    if (st.size > MAX_SCRIPT) {
      out.push({ path, type: 'script', bytes: st.size });
      continue;
    }
    const text = await readFile(path, 'utf8').catch(() => '');
    out.push({ path, type: 'script', bytes: st.size, does: behaviors(text) });
  }
  return out;
}

// ---------------------------------------------------------------------------

export interface Owner {
  /** user: your own settings; managed: settings your organization installed; plugin; tool (an add-on). */
  type: 'user' | 'managed' | 'plugin' | 'tool';
  /** Plugin "name@market", or the tool's name. */
  name?: string;
}

/** One command, with every event it is hooked on. */
export interface HookEntry {
  agent: string;
  source: CommandTarget['source'];
  /** Events and tool matchers the command runs on. */
  events: Array<{ event?: string; matcher?: string }>;
  owner: Owner;
  /** Masked and shortened. */
  command: string;
  location: string;
  does: Behavior[];
  runs: Executable[];
}

export interface AgentSummary {
  id: string;
  name: string;
  hooks: number;
  /** Hook count per event. */
  events: Record<string, number>;
  /** Hooks by owner: you, your organization, plugins, add-ons. */
  owners: { user: number; managed: number; plugin: number; tool: number };
  mcpServers: { total: number; stdio: number; remote: number };
  plugins: number;
  instructions: Partial<Record<InstructionTarget['type'], number>>;
  packages: number;
  traces: { files: number; bytes: number };
}

export interface Inventory {
  generatedAt: string;
  agents: AgentSummary[];
  hooks: HookEntry[];
  /** Compiled programs the agents run on their own: malax cannot read them, only say who signed them and where they hook in. */
  blackBoxes: Array<{ path: string; bytes: number; signer?: Signer; uses: Array<{ agent: string; events: number; owner: Owner }> }>;
  mcpServers: Array<{ agent: string; name: string; transport: string; target: string; owner: Owner; location: string }>;
  tools: ToolTarget[];
}

/** Root of the plugin a target came from, for ${CLAUDE_PLUGIN_ROOT}: the folder above hooks/hooks.json or .mcp.json. */
export function pluginRoot(location: string, home: string): string | undefined {
  const file = location.split(' → ')[0]!.replace(/^~(?=\/)/, home);
  if (/\/hooks\/hooks\.json$/.test(file)) return dirname(dirname(file));
  if (/\/\.mcp\.json$/.test(file)) return dirname(file);
  return undefined;
}

const MANAGED = /^(?:\/Library\/Application Support\/ClaudeCode\/|\/etc\/claude-code\/|\/etc\/codex\/|C:\\ProgramData\\)/;

/** Who installed a hook or MCP server: an add-on (by its `owns`), a plugin, your organization's managed settings, or you. */
export function hookOwner(t: { origin?: string; location?: string }, command: string, tools: AgentAdapter[]): Owner {
  const tool = tools.find((x) => x.owns?.(command));
  if (tool) return { type: 'tool', name: tool.name };
  if (t.origin) return { type: 'plugin', name: t.origin };
  if (MANAGED.test(t.location ?? '')) return { type: 'managed' };
  return { type: 'user' };
}

/** Variables a hook command can use, for finding the scripts it runs. */
export function hookVars(location: string, ctx: ScanContext): Record<string, string> {
  const root = pluginRoot(location, ctx.home);
  return { HOME: ctx.home, ...(root ? { CLAUDE_PLUGIN_ROOT: root, PLUGIN_ROOT: root } : {}), CLAUDE_PROJECT_DIR: ctx.cwd };
}

export interface HookCounts {
  id: string;
  name: string;
  total: number;
  owners: { user: number; managed: number; plugin: number; tool: number };
}

/** Hooks per agent by owner, and how many distinct compiled programs they run: the short version of `malax report`. */
export function hookSummary(adapters: AgentAdapter[], targets: Target[], ctx: ScanContext): { agents: HookCounts[]; blackBoxes: number } {
  const tools = adapters.filter((a) => a.kind === 'tool');
  const agents: HookCounts[] = adapters.filter((a) => a.kind !== 'tool').map((a) => ({ id: a.id, name: a.name, total: 0, owners: { user: 0, managed: 0, plugin: 0, tool: 0 } }));
  const binaries = new Set<string>();
  const seen = new Set<string>();
  for (const t of targets) {
    if (t.kind !== 'command' || t.source === 'mcp') continue;
    const a = agents.find((x) => x.id === t.agent);
    if (!a) continue;
    if (t.source === 'hook') {
      a.total++;
      a.owners[hookOwner(t, t.command, tools).type]++;
    }
    // Black boxes count every command the agent runs on its own, as `malax report` does.
    if (seen.has(t.command)) continue;
    seen.add(t.command);
    for (const p of executables(t.command, hookVars(t.location, ctx))) if (isBinary(p)) binaries.add(p);
  }
  return { agents: agents.filter((a) => a.total > 0), blackBoxes: binaries.size };
}

export async function buildInventory(ctx: ScanContext, plugins: MalaxPlugin[], options: { agents?: string[] } = {}): Promise<Inventory> {
  const { Registry } = await import('./engine.js');
  const registry = new Registry(plugins);
  const adapters: AgentAdapter[] = [];
  for (const a of registry.agents) {
    if (options.agents?.length && !options.agents.includes(a.id)) continue;
    try {
      if (await a.detect(ctx)) adapters.push(a);
    } catch {
      /* skip */
    }
  }
  const tools = adapters.filter((a) => a.kind === 'tool');
  const ownerOf = (t: { origin?: string; location?: string }, command: string): Owner => hookOwner(t, command, tools);

  const inv: Inventory = { generatedAt: new Date().toISOString(), agents: [], hooks: [], blackBoxes: [], mcpServers: [], tools: [] };
  for (const a of adapters) {
    let targets: Target[] = [];
    try {
      targets = await a.collect(ctx);
    } catch {
      continue;
    }
    if (a.kind === 'tool') {
      inv.tools.push(...targets.filter((t): t is ToolTarget => t.kind === 'tool'));
      continue;
    }
    const summary: AgentSummary = {
      id: a.id,
      name: a.name,
      hooks: 0,
      events: {},
      owners: { user: 0, managed: 0, plugin: 0, tool: 0 },
      mcpServers: { total: 0, stdio: 0, remote: 0 },
      plugins: 0,
      instructions: {},
      packages: 0,
      traces: { files: 0, bytes: 0 },
    };
    const grouped = new Map<string, HookEntry>();
    for (const t of targets) {
      if (t.kind === 'command' && (t.source === 'hook' || t.source === 'statusline' || t.source === 'other')) {
        const owner = ownerOf(t, t.command);
        if (t.source === 'hook') {
          summary.hooks++;
          summary.events[t.event ?? '?'] = (summary.events[t.event ?? '?'] ?? 0) + 1;
          summary.owners[owner.type]++;
        }
        const key = `${a.id}\0${owner.type}\0${owner.name ?? ''}\0${t.source}\0${t.command}`;
        const seen = grouped.get(key);
        if (seen) {
          seen.events.push({ event: t.event, matcher: t.matcher });
          continue;
        }
        const vars = hookVars(t.location, ctx);
        const entry: HookEntry = {
          agent: a.id,
          source: t.source,
          events: [{ event: t.event, matcher: t.matcher }],
          owner,
          command: truncate(maskAll(t.command), 240),
          location: t.location,
          does: behaviors(t.command),
          runs: await inspect(t.command, vars),
        };
        grouped.set(key, entry);
        inv.hooks.push(entry);
      } else if (t.kind === 'mcp-server') {
        summary.mcpServers.total++;
        const remote = !!t.url;
        summary.mcpServers[remote ? 'remote' : 'stdio']++;
        const target = remote ? t.url! : [t.command, ...(t.args ?? [])].filter(Boolean).join(' ');
        inv.mcpServers.push({ agent: a.id, name: t.name, transport: t.transport ?? (remote ? 'http' : 'stdio'), target: truncate(maskAll(target), 160), owner: ownerOf(t, target), location: t.location });
      } else if (t.kind === 'plugin') summary.plugins++;
      else if (t.kind === 'instruction') summary.instructions[t.type] = (summary.instructions[t.type] ?? 0) + 1;
      else if (t.kind === 'package') summary.packages++;
    }
    try {
      for (const f of (await a.traceFiles?.(ctx)) ?? []) {
        summary.traces.files++;
        summary.traces.bytes += await stat(f).then((s) => s.size, () => 0);
      }
    } catch {
      /* skip */
    }
    inv.agents.push(summary);
  }
  // Black boxes: every compiled program a hook runs, with where it hooks in.
  const boxes = new Map<string, Inventory['blackBoxes'][number]>();
  for (const h of inv.hooks) {
    for (const r of h.runs) {
      if (r.type !== 'binary') continue;
      const box = boxes.get(r.path) ?? { path: r.path, bytes: r.bytes ?? 0, ...(r.signer ? { signer: r.signer } : {}), uses: [] };
      const use = box.uses.find((u) => u.agent === h.agent && u.owner.type === h.owner.type);
      if (use) use.events += h.events.length;
      else box.uses.push({ agent: h.agent, events: h.events.length, owner: h.owner });
      boxes.set(r.path, box);
    }
  }
  inv.blackBoxes = [...boxes.values()].sort((x, y) => y.uses.reduce((n, u) => n + u.events, 0) - x.uses.reduce((n, u) => n + u.events, 0));
  return inv;
}

/** Folder for a hook's executable paths in output, so they read like the command. */
export function displayPath(p: string, home: string): string {
  return p.startsWith(home) ? `~${p.slice(home.length)}` : p;
}
