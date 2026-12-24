import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import * as zlib from 'node:zlib';
import {
  CATEGORIES,
  SEVERITY_ORDER,
  type AgentAdapter,
  type AnyRule,
  type Category,
  type Finding,
  type MalaPlugin,
  type Match,
  type Refs,
  type RuleResult,
  type ScanContext,
  type Target,
  type TargetKind,
} from './types.js';
import { shortHash, tildify } from './util.js';
import { score } from './score.js';
import { addMessages, tr } from './i18n/index.js';

export interface ScanOptions {
  /** Categories to scan. Defaults to all. */
  categories?: Category[];
  /** Rule ids to skip. */
  disable?: string[];
  /** Agent ids to scan. Defaults to every detected agent. */
  agents?: string[];
}

export type ScanEvent =
  | { type: 'agents'; agents: Array<{ id: string; name: string }> }
  | { type: 'stage'; category: Category; status: 'running' | 'done'; count?: number }
  | { type: 'progress'; category: Category; done: number; total: number };

export interface ScanResult {
  findings: Finding[];
  score: number;
  agents: Array<{ id: string; name: string }>;
  plugins: Array<{ name: string; version?: string; rules: number; agents: number }>;
  stats: { targets: number; traceFiles: number; traceLines: number; rules: number };
  /** Rules that threw. A broken plugin rule never aborts the scan. */
  errors: string[];
  durationMs: number;
}

interface Registered {
  rule: AnyRule;
  plugin: string;
}

/** Category a finding falls under when the rule does not set one. */
export function defaultCategory(t: Target): Category {
  switch (t.kind) {
    case 'command':
      return t.source === 'mcp' ? 'mcp' : t.source === 'other' ? 'perms' : 'hooks';
    case 'mcp-server':
      return 'mcp';
    case 'settings':
      return 'perms';
    case 'instruction':
    case 'plugin':
      return 'plugins';
    case 'package':
      return 'vulns';
    case 'trace-line':
      return 'traces';
  }
}

function mergeRefs(a: Refs | undefined, b: Refs | undefined): Refs {
  if (!b) return a ?? {};
  const out: Refs = { ...(a ?? {}) };
  for (const [k, v] of Object.entries(b) as Array<[keyof Refs, string[] | undefined]>) {
    if (v?.length) out[k] = [...new Set([...(out[k] ?? []), ...v])];
  }
  return out;
}

function normalize(result: RuleResult): Match[] {
  if (!result) return [];
  if (result === true) return [{}];
  return Array.isArray(result) ? result : [result];
}

export class Registry {
  readonly rulesByKind = new Map<TargetKind, Registered[]>();
  readonly agents: AgentAdapter[] = [];
  readonly plugins: ScanResult['plugins'] = [];
  private readonly ruleIds = new Map<string, string>();

  constructor(plugins: MalaPlugin[], disable: string[] = []) {
    const off = new Set(disable);
    for (const p of plugins) {
      for (const [locale, messages] of Object.entries(p.messages ?? {})) addMessages(locale, messages);
      for (const rule of p.rules ?? []) {
        const owner = this.ruleIds.get(rule.id);
        if (owner) throw new Error(`Rule id "${rule.id}" from plugin "${p.name}" is already defined by "${owner}". Use a unique prefix for your rules.`);
        this.ruleIds.set(rule.id, p.name);
        if (off.has(rule.id)) continue;
        const list = this.rulesByKind.get(rule.kind) ?? [];
        list.push({ rule, plugin: p.name });
        this.rulesByKind.set(rule.kind, list);
      }
      for (const a of p.agents ?? []) {
        if (this.agents.some((x) => x.id === a.id)) throw new Error(`Agent "${a.id}" from plugin "${p.name}" is already registered.`);
        this.agents.push(a);
      }
      this.plugins.push({ name: p.name, version: p.version, rules: p.rules?.length ?? 0, agents: p.agents?.length ?? 0 });
    }
  }

  get ruleCount(): number {
    let n = 0;
    for (const l of this.rulesByKind.values()) n += l.length;
    return n;
  }
}

class Collector {
  private readonly byKey = new Map<string, Finding>();
  readonly errors: string[] = [];
  private readonly noted = new Set<string>();

  constructor(private readonly categories: Set<Category>) {}

  /** Record a message once per key. */
  note(key: string, message: string): void {
    if (this.noted.has(key)) return;
    this.noted.add(key);
    this.errors.push(message);
  }

  apply(reg: Registered, target: Target): void {
    let result: RuleResult;
    try {
      result = reg.rule.check(target as never);
    } catch (e) {
      if (this.errors.length < 20) this.errors.push(`${reg.plugin} ${reg.rule.id}: ${(e as Error).message}`);
      return;
    }
    for (const m of normalize(result)) this.add(reg, target, m);
  }

  private add(reg: Registered, target: Target, m: Match): void {
    const { rule } = reg;
    const category = rule.category ?? defaultCategory(target);
    if (!this.categories.has(category)) return;
    const location = m.location ?? (target.kind === 'trace-line' ? traceLocation(target) : target.location);
    const title = m.title ?? tr(`${rule.id}.title`, rule.title);
    // Keyed matches (e.g. a secret value) collapse across locations; the key itself is never stored.
    const dedupe = m.key !== undefined ? `${rule.id}\0k\0${shortHash(m.key)}` : `${rule.id}\0${location}\0${title}\0${m.evidence ?? ''}`;
    const existing = this.byKey.get(dedupe);
    if (existing) {
      existing.occurrences++;
      return;
    }
    this.byKey.set(dedupe, {
      id: `${rule.id}-${shortHash(dedupe).slice(0, 6)}`,
      rule: rule.id,
      severity: m.severity ?? rule.severity,
      category,
      agent: target.agent,
      title,
      location,
      evidence: m.evidence,
      occurrences: 1,
      why: m.why ?? tr(`${rule.id}.why`, rule.why),
      fix: m.fix ?? tr(`${rule.id}.fix`, rule.fix),
      plugin: reg.plugin,
      refs: mergeRefs(rule.refs, m.refs),
    });
  }

  findings(): Finding[] {
    return [...this.byKey.values()].sort(
      (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || CATEGORIES.indexOf(a.category) - CATEGORIES.indexOf(b.category) || a.title.localeCompare(b.title),
    );
  }
}

function traceLocation(t: Extract<Target, { kind: 'trace-line' }>): string {
  if (!t.section) return `${t.location}:${t.line}`;
  return t.line > 1 ? `${t.location} → ${t.section}, line ${t.line}` : `${t.location} → ${t.section}`;
}

/** Trace files that are SQLite databases (Codex keeps thread history and logs this way). */
export function isSqliteFile(file: string): boolean {
  return /\.(?:sqlite3?|db)$/.test(file);
}

async function scanTraceFile(file: string, agent: string, ctx: ScanContext, rules: Registered[], out: Collector): Promise<number> {
  if (isSqliteFile(file)) return scanSqliteFile(file, agent, ctx, rules, out);
  const location = tildify(file, ctx.home);
  // Compressed transcripts (Codex stores sessions as .jsonl.zst) are decompressed on the fly.
  const raw = createReadStream(file);
  let input: NodeJS.ReadableStream & { setEncoding(e: BufferEncoding): unknown } = raw;
  if (file.endsWith('.zst')) {
    if (typeof zlib.createZstdDecompress !== 'function') {
      raw.destroy();
      out.note('zstd', `Skipped .zst traces: Node ${process.versions.node} has no zstd support (needs 22.15+).`);
      return 0;
    }
    input = raw.pipe(zlib.createZstdDecompress());
  } else if (file.endsWith('.gz')) input = raw.pipe(zlib.createGunzip());
  input.setEncoding('utf8');
  const rl = createInterface({ input, crlfDelay: Infinity });
  let line = 0;
  try {
    for await (const text of rl) {
      line++;
      const target: Target = { kind: 'trace-line', agent, file, line, text, location };
      for (const r of rules) out.apply(r, target);
    }
  } catch {
    /* unreadable or vanished mid-scan: keep what we have */
  }
  return line;
}

type SqliteModule = typeof import('node:sqlite');
let sqliteModule: Promise<SqliteModule | undefined> | undefined;

/** node:sqlite, loaded on first use with its experimental warning silenced (it would garble the TUI). */
function loadSqlite(): Promise<SqliteModule | undefined> {
  sqliteModule ??= (async () => {
    const emit = process.emitWarning;
    process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
      const text = typeof warning === 'string' ? warning : warning.message;
      if (/SQLite/i.test(text)) return;
      return (emit as (...a: unknown[]) => void).call(process, warning, ...rest);
    }) as typeof process.emitWarning;
    try {
      // Built at runtime: bundlers strip the node: prefix, and node:sqlite only exists with it.
      const specifier = ['node', 'sqlite'].join(':');
      return (await import(specifier)) as SqliteModule;
    } catch {
      return undefined;
    } finally {
      process.emitWarning = emit;
    }
  })();
  return sqliteModule;
}

/** Text of a cell: strings as is; blobs decompressed (zstd, gzip) and decoded when they hold text. */
function cellText(v: unknown): string | undefined {
  if (typeof v === 'string') return v;
  if (!(v instanceof Uint8Array) || v.length < 8) return undefined;
  let buf = Buffer.from(v.buffer, v.byteOffset, v.byteLength);
  try {
    if (buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd && typeof zlib.zstdDecompressSync === 'function') buf = zlib.zstdDecompressSync(buf);
    else if (buf[0] === 0x1f && buf[1] === 0x8b) buf = zlib.gunzipSync(buf);
  } catch {
    return undefined;
  }
  // Skip binary: NUL bytes in the first KiB.
  if (buf.subarray(0, 1024).includes(0)) return undefined;
  return buf.toString('utf8');
}

const quoteIdent = (s: string) => `"${s.replace(/"/g, '""')}"`;

async function scanSqliteFile(file: string, agent: string, ctx: ScanContext, rules: Registered[], out: Collector): Promise<number> {
  const sqlite = await loadSqlite();
  if (!sqlite) {
    out.note('sqlite', `Skipped SQLite traces: Node ${process.versions.node} has no node:sqlite (needs 22.13+).`);
    return 0;
  }
  const location = tildify(file, ctx.home);
  let db: InstanceType<SqliteModule['DatabaseSync']>;
  try {
    db = new sqlite.DatabaseSync(file, { readOnly: true });
  } catch {
    return 0; // locked, encrypted or not a database
  }
  let lines = 0;
  let rows = 0;
  try {
    const tables = db.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_sqlx_%'").all() as Array<{ name: string; sql: string | null }>;
    for (const { name, sql } of tables) {
      const withoutRowid = /WITHOUT\s+ROWID/i.test(sql ?? '');
      let stmt;
      try {
        stmt = db.prepare(`SELECT ${withoutRowid ? '' : 'rowid AS __mala_rowid, '}* FROM ${quoteIdent(name)}`);
      } catch {
        continue; // virtual tables without their module, etc.
      }
      let ordinal = 0;
      for (const row of stmt.iterate() as Iterable<Record<string, unknown>>) {
        ordinal++;
        const id = withoutRowid ? ordinal : row.__mala_rowid;
        for (const [col, v] of Object.entries(row)) {
          if (col === '__mala_rowid') continue;
          const text = cellText(v);
          if (!text) continue;
          const section = `${name}.${col} row ${String(id)}`;
          let line = 0;
          for (const t of text.split('\n')) {
            line++;
            const target: Target = { kind: 'trace-line', agent, file, line, text: t, location, section };
            for (const r of rules) out.apply(r, target);
          }
          lines += line;
        }
        // Let the TUI repaint during big databases.
        if (++rows % 5000 === 0) await new Promise((r) => setImmediate(r));
      }
    }
  } catch (e) {
    out.note(`sqlite:${file}`, `${location}: ${(e as Error).message}`);
  } finally {
    db.close();
  }
  return lines;
}

export async function runScan(ctx: ScanContext, plugins: MalaPlugin[], options: ScanOptions = {}, onEvent: (e: ScanEvent) => void = () => {}): Promise<ScanResult> {
  const started = Date.now();
  const registry = new Registry(plugins, options.disable);
  const categories = new Set(options.categories?.length ? options.categories : CATEGORIES);
  const out = new Collector(categories);

  const agents: AgentAdapter[] = [];
  for (const a of registry.agents) {
    if (options.agents?.length && !options.agents.includes(a.id)) continue;
    try {
      if (await a.detect(ctx)) agents.push(a);
    } catch (e) {
      out.errors.push(`agent ${a.id} detect: ${(e as Error).message}`);
    }
  }
  onEvent({ type: 'agents', agents: agents.map((a) => ({ id: a.id, name: a.name })) });

  // Config-level targets.
  const targets: Target[] = [];
  for (const a of agents) {
    try {
      targets.push(...(await a.collect(ctx)));
    } catch (e) {
      out.errors.push(`agent ${a.id} collect: ${(e as Error).message}`);
    }
  }
  const configCategories = CATEGORIES.filter((c) => c !== 'traces' && categories.has(c));
  for (const c of configCategories) onEvent({ type: 'stage', category: c, status: 'running' });
  for (const t of targets) {
    for (const r of registry.rulesByKind.get(t.kind) ?? []) out.apply(r, t);
  }
  const counts = (c: Category) => out.findings().filter((f) => f.category === c).length;
  for (const c of configCategories) onEvent({ type: 'stage', category: c, status: 'done', count: counts(c) });

  // Traces, streamed line by line.
  let traceFiles = 0;
  let traceLines = 0;
  const traceRules = registry.rulesByKind.get('trace-line') ?? [];
  if (categories.has('traces')) {
    onEvent({ type: 'stage', category: 'traces', status: 'running' });
    const files: Array<{ file: string; agent: string }> = [];
    for (const a of agents) {
      try {
        for (const file of (await a.traceFiles?.(ctx)) ?? []) files.push({ file, agent: a.id });
      } catch (e) {
        out.errors.push(`agent ${a.id} traceFiles: ${(e as Error).message}`);
      }
    }
    traceFiles = files.length;
    let done = 0;
    for (const { file, agent } of files) {
      if (traceRules.length > 0) traceLines += await scanTraceFile(file, agent, ctx, traceRules, out);
      done++;
      onEvent({ type: 'progress', category: 'traces', done, total: files.length });
    }
    onEvent({ type: 'stage', category: 'traces', status: 'done', count: counts('traces') });
  }

  const findings = out.findings();
  return {
    findings,
    score: score(findings),
    agents: agents.map((a) => ({ id: a.id, name: a.name })),
    plugins: registry.plugins,
    stats: { targets: targets.length, traceFiles, traceLines, rules: registry.ruleCount },
    errors: out.errors,
    durationMs: Date.now() - started,
  };
}
