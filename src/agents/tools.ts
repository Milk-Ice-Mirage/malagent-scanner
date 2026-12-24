import { execFile } from 'node:child_process';
import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { parse as parseToml } from 'smol-toml';
import type { ScanContext, ToolTarget } from '../types.js';
import { isObject, tildify } from '../util.js';
import { isSqliteFile, loadSqlite } from '../sqlite.js';

/**
 * Building blocks for adapters of tools that plug into agents from the outside
 * (`kind: 'tool'`). They measure a black box by its footprint: the hooks it installed,
 * the files it changed, the data it keeps, the hosts its own logs say it talked to.
 * Everything is read-only; nothing here runs the tool.
 */

const codexHome = (ctx: ScanContext) => (ctx.home === process.env.HOME && process.env.CODEX_HOME) || join(ctx.home, '.codex');

/** Agent config files that can hold hooks, by agent. */
export function hookFiles(ctx: ScanContext): Array<{ agent: string; file: string }> {
  const h = ctx.home;
  return [
    { agent: 'claude-code', file: join(h, '.claude', 'settings.json') },
    { agent: 'claude-code', file: join(h, '.claude', 'settings.local.json') },
    { agent: 'codex', file: join(codexHome(ctx), 'hooks.json') },
    { agent: 'codex', file: join(codexHome(ctx), 'config.toml') },
    { agent: 'cursor', file: join(h, '.cursor', 'hooks.json') },
    { agent: 'gemini-cli', file: join(h, '.gemini', 'settings.json') },
  ];
}

/** Every hook command in a parsed `hooks` object, in either shape: `{ hooks: [{ command }] }` groups, or `{ command }` entries (Cursor). */
function hookCommands(hooks: unknown): Array<{ event: string; command: string }> {
  const out: Array<{ event: string; command: string }> = [];
  if (!isObject(hooks)) return out;
  for (const [event, groups] of Object.entries(hooks)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups) {
      if (!isObject(g)) continue;
      if (typeof g.command === 'string') out.push({ event, command: g.command });
      if (Array.isArray(g.hooks)) for (const h of g.hooks) if (isObject(h) && typeof h.command === 'string') out.push({ event, command: h.command });
    }
  }
  return out;
}

/** Hooks a tool installed into agents, found by `owns` on each hook command. */
export async function hookIntegrations(ctx: ScanContext, owns: (command: string) => boolean): Promise<ToolTarget['integrations']> {
  const out: ToolTarget['integrations'] = [];
  for (const { agent, file } of hookFiles(ctx)) {
    let doc: unknown;
    try {
      const text = await readFile(file, 'utf8');
      doc = file.endsWith('.toml') ? parseToml(text) : JSON.parse(text);
    } catch {
      continue;
    }
    if (!isObject(doc)) continue;
    const mine = hookCommands(doc.hooks).filter((h) => owns(h.command));
    if (mine.length) out.push({ agent, file: tildify(file, ctx.home), hooks: mine.length, events: [...new Set(mine.map((h) => h.event))] });
  }
  return out;
}

const RC_FILES = ['.zshrc', '.zprofile', '.zshenv', '.bashrc', '.bash_profile', '.profile', '.config/fish/config.fish'];

/** Lines of shell startup files that mention `needle`, e.g. a PATH export the installer added. */
export async function shellRcLines(ctx: ScanContext, needle: string): Promise<ToolTarget['shellRc']> {
  const out: ToolTarget['shellRc'] = [];
  for (const rel of RC_FILES) {
    const file = join(ctx.home, rel);
    let text: string;
    try {
      text = await readFile(file, 'utf8');
    } catch {
      continue;
    }
    text.split('\n').forEach((line, i) => {
      if (line.includes(needle)) out.push({ file: tildify(file, ctx.home), line: i + 1, text: line.trim() });
    });
  }
  return out;
}

/** Entries of the global git config (`~/.gitconfig`, `~/.config/git/config`) whose key or value mentions `needle`. */
export async function gitConfigEntries(ctx: ScanContext, needle: string | RegExp): Promise<ToolTarget['gitConfig']> {
  const out: ToolTarget['gitConfig'] = [];
  const test = (s: string) => (typeof needle === 'string' ? s.includes(needle) : needle.test(s));
  for (const file of [join(ctx.home, '.gitconfig'), join(ctx.home, '.config', 'git', 'config')]) {
    let text: string;
    try {
      text = await readFile(file, 'utf8');
    } catch {
      continue;
    }
    let section = '';
    for (const raw of text.split('\n')) {
      const line = raw.trim();
      const sec = /^\[([^\]\s"]+)(?:\s+"([^"]*)")?\]/.exec(line);
      if (sec) {
        section = sec[2] !== undefined ? `${sec[1]}.${sec[2]}` : sec[1]!;
        continue;
      }
      const kv = /^([A-Za-z0-9-]+)\s*=\s*(.*)$/.exec(line);
      if (!kv) continue;
      const key = `${section}.${kv[1]}`.toLowerCase();
      const value = kv[2]!.replace(/^"(.*)"$/, '$1');
      if (test(key) || test(value)) out.push({ file: tildify(file, ctx.home), key, value: tildify(value, ctx.home) });
    }
  }
  return out;
}

/** Commands malax treats as worth noticing when a tool's bin directory shadows them. */
const SHADOWED = ['git', 'node', 'npm', 'npx', 'python', 'python3', 'pip', 'ssh', 'curl', 'claude', 'codex', 'cursor', 'gh'];

/** Executables in `binDir` that would run instead of the real command, when `binDir` is on PATH. */
export async function shims(binDir: string): Promise<string[]> {
  try {
    return (await readdir(binDir)).filter((n) => SHADOWED.includes(n.replace(/\.exe$/, '')));
  } catch {
    return [];
  }
}

/** Files in a data directory with their sizes (a SQLite file's -wal included), and for SQLite, row counts per table. */
export async function dataStores(ctx: ScanContext, dir: string): Promise<ToolTarget['dataStores']> {
  const out: ToolTarget['dataStores'] = [];
  let names: string[];
  try {
    names = await readdir(dir);
  } catch {
    return out;
  }
  const sqlite = await loadSqlite();
  for (const name of names.sort()) {
    if (/-(?:wal|shm|journal)$|\.(?:sock|lock|pid)$/.test(name)) continue;
    const file = join(dir, name);
    let st;
    try {
      st = await stat(file);
    } catch {
      continue;
    }
    if (!st.isFile() || st.size === 0) continue;
    let bytes = st.size;
    let tables: Array<{ name: string; rows: number }> | undefined;
    if (isSqliteFile(file)) {
      try {
        bytes += (await stat(`${file}-wal`)).size;
      } catch {
        /* no WAL */
      }
      if (sqlite) {
        try {
          const db = new sqlite.DatabaseSync(file, { readOnly: true });
          try {
            const list = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all() as Array<{ name: string }>;
            tables = list.map((t) => ({ name: t.name, rows: Number((db.prepare(`SELECT count(*) AS n FROM "${t.name.replace(/"/g, '""')}"`).get() as { n: number }).n) }));
          } finally {
            db.close();
          }
        } catch {
          /* locked or not readable */
        }
      }
    }
    out.push({ path: tildify(file, ctx.home), bytes, ...(tables ? { tables } : {}) });
  }
  return out;
}

/** Log files under the given directories (recursively, a few levels down). */
export async function logFiles(dirs: string[], depth = 3): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string, d: number) => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory() && d > 0) await walk(p, d - 1);
      else if (e.isFile() && /\.(?:log|txt|jsonl)$|_rCURRENT\.log$/.test(e.name)) out.push(p);
    }
  };
  for (const d of dirs) await walk(d, depth);
  return out.sort();
}

const URL_HOST = /\bhttps?:\/\/([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?/g;
const FAILED = /\b(?:fail(?:ed|ure)?|refused|error|timed?\s*out|dropped|unreachable)\b/i;
const SENT = /\b(?:event|request|data)\s+(?:sent|delivered|uploaded)\b|\bstatus[=: ]+2\d\d\b/i;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const EVENT = /\bEVENT_[A-Z0-9_]+\b/g;
const MAX_LOG_BYTES = 50 * 1024 * 1024;

/**
 * What a tool's own logs say about its network traffic: every host it logged a URL for,
 * how many of those lines were failures, what the logged requests carried (an email
 * address, a hardware device id), and the event names it logged. Values are never kept.
 */
export async function networkFromLogs(files: string[]): Promise<ToolTarget['network']> {
  type Acc = { requests: number; failed: number; sent: number; carries: Set<string>; events: Set<string> };
  const byHost = new Map<string, Acc>();
  const acc = (host: string) => {
    let h = byHost.get(host);
    if (!h) byHost.set(host, (h = { requests: 0, failed: 0, sent: 0, carries: new Set(), events: new Set() }));
    return h;
  };
  let budget = MAX_LOG_BYTES;
  let hardwareId = false;
  for (const file of files) {
    let text: string;
    try {
      const st = await stat(file);
      if (st.size > budget) continue;
      budget -= st.size;
      text = await readFile(file, 'utf8');
    } catch {
      continue;
    }
    if (/device[_ ]?id[^\n]{0,60}\bhardware\b/i.test(text)) hardwareId = true;
    const inFile = new Set<string>();
    let sentLines = 0;
    const fileEvents = new Set(text.match(EVENT) ?? []);
    for (const line of text.split('\n')) {
      const hosts = new Set([...line.matchAll(URL_HOST)].map((m) => m[1]!.toLowerCase()));
      if (hosts.size === 0) {
        if (SENT.test(line)) sentLines++;
        continue;
      }
      for (const host of hosts) {
        inFile.add(host);
        const h = acc(host);
        if (FAILED.test(line)) h.failed++;
        else if (SENT.test(line)) h.sent++;
        else h.requests++;
        if (EMAIL.test(line.replace(URL_HOST, ''))) h.carries.add('email');
      }
    }
    // "event sent: EVENT_…" lines name no host: credit them to the one host this log talks to.
    if (inFile.size === 1) {
      const h = acc([...inFile][0]!);
      h.sent += sentLines;
      for (const e of fileEvents) h.events.add(e);
    }
  }
  return [...byHost].map(([host, h]) => ({
    host,
    requests: h.requests,
    failed: h.failed,
    sent: h.sent,
    carries: [...h.carries, ...(hardwareId && h.carries.size > 0 ? ['hardware-id'] : [])],
    events: [...h.events].sort(),
  }));
}

/** Running processes whose command line matches `pattern` (macOS and Linux; empty elsewhere). */
export function processes(pattern: RegExp): Promise<ToolTarget['processes']> {
  if (process.platform === 'win32') return Promise.resolve([]);
  return new Promise((resolve) => {
    execFile('ps', ['-axo', 'pid=,command='], { maxBuffer: 16 * 1024 * 1024, timeout: 5000 }, (err, stdout) => {
      if (err) return resolve([]);
      const out: ToolTarget['processes'] = [];
      for (const line of stdout.split('\n')) {
        const m = /^\s*(\d+)\s+(.*)$/.exec(line);
        if (m && pattern.test(m[2]!)) out.push({ pid: Number(m[1]), command: m[2]!.trim() });
      }
      resolve(out);
    });
  });
}
