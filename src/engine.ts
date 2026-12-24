import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { createHash, type Hash } from 'node:crypto';
import { createInterface } from 'node:readline';
import * as zlib from 'node:zlib';
import {
  CATEGORIES,
  SEVERITY_ORDER,
  type AgentAdapter,
  type AnyRule,
  type Category,
  type Finding,
  type MalaxPlugin,
  type Match,
  type Refs,
  type RuleResult,
  type ScanContext,
  type Target,
  type TargetKind,
} from './types.js';
import { shortHash, tildify } from './util.js';
import { score } from './score.js';
import { addMessages, getLocale, tr } from './i18n/index.js';
import type { CachedFinding, ScannedFile, TraceCache } from './state.js';
import { isSqliteFile, loadSqlite, type SqliteModule } from './sqlite.js';
import { hookSummary, type HookCounts } from './inventory.js';

export interface ScanOptions {
  /** Categories to scan. Defaults to all. */
  categories?: Category[];
  /** Rule ids to skip. */
  disable?: string[];
  /** Agent ids to scan. Defaults to every detected agent. */
  agents?: string[];
  /**
   * Trace files scanned before (see state.ts). Unchanged files are skipped and their
   * recorded findings reused; logs that only grew are scanned from where the last scan stopped.
   * The object is updated in place; the caller saves it.
   */
  traceCache?: TraceCache;
  /** Ignore what traceCache says and scan every file again (it is still updated). */
  rescan?: boolean;
}

export type ScanEvent =
  | { type: 'agents'; agents: Array<{ id: string; name: string; kind?: 'agent' | 'tool' }> }
  | { type: 'stage'; category: Category; status: 'running' | 'done'; count?: number }
  | { type: 'progress'; category: Category; done: number; total: number };

export interface ScanResult {
  findings: Finding[];
  score: number;
  /** Detected agents, and tools that plug into them (kind "tool"). */
  agents: Array<{ id: string; name: string; kind?: 'agent' | 'tool' }>;
  plugins: Array<{ name: string; version?: string; rules: number; agents: number }>;
  /**
   * traceLines counts lines read in this scan; traceCached counts files skipped
   * because they had not changed since the last scan.
   */
  stats: { targets: number; traceFiles: number; traceLines: number; traceCached: number; rules: number };
  /** Hooks per agent by who installed them, and the number of compiled programs they run (details: `malax report`). */
  hooks?: { agents: HookCounts[]; blackBoxes: number };
  /** The HTML report written after the scan (set by the CLI). */
  reportFile?: string;
  /** Why the HTML report could not be written. */
  reportError?: string;
  /** Risks from the register that were open last time and are no longer found (set by the CLI). */
  resolved?: number;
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
    case 'tool':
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

  constructor(plugins: MalaxPlugin[], disable: string[] = []) {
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
  readonly errors: string[];
  private readonly noted: Set<string>;

  /** A child collector (one per trace file) shares its parent's errors. */
  constructor(
    private readonly categories: Set<Category>,
    parent?: Collector,
  ) {
    this.errors = parent?.errors ?? [];
    this.noted = parent?.noted ?? new Set();
  }

  child(): Collector {
    return new Collector(this.categories, this);
  }

  /** Findings with the keys they dedupe on, to record per file. */
  entries(): CachedFinding[] {
    return [...this.byKey].map(([dedupe, finding]) => ({ dedupe, finding }));
  }

  /** Add findings recorded elsewhere (another file, an earlier scan), collapsing duplicates. */
  merge(entries: CachedFinding[]): void {
    for (const { dedupe, finding } of entries) {
      const existing = this.byKey.get(dedupe);
      if (existing) existing.occurrences += finding.occurrences;
      else {
        this.byKey.set(dedupe, { ...finding, refs: { ...finding.refs } });
        this.ids.add(finding.id);
      }
    }
  }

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
      id: this.stableId(rule.id, m.key !== undefined ? `k\0${shortHash(m.key)}` : `${location}\0${m.evidence ?? ''}`),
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

  private readonly ids = new Set<string>();

  /**
   * Finding ids are what the risk register remembers, so they must not change with the
   * interface language: they hash the rule, location and evidence, never the (translated)
   * title. Two different matches with the same location and evidence get -2, -3, ….
   */
  private stableId(rule: string, basis: string): string {
    const base = `${rule}-${shortHash(`${rule}\0${basis}`).slice(0, 6)}`;
    let id = base;
    for (let n = 2; this.ids.has(id); n++) id = `${base}-${n}`;
    this.ids.add(id);
    return id;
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

export { isSqliteFile } from './sqlite.js';

/** Where a plain-text log was left off: bytes and lines up to the last complete line, and their SHA-256. */
interface Resume {
  offset: number;
  lines: number;
  sha256: string;
}

interface Scanned {
  /** Lines read in this scan. */
  read: number;
  record?: Pick<ScannedFile, 'sha256' | 'offset' | 'lines' | 'tables'>;
  /** The file no longer starts with what the last scan saw. */
  mismatch?: boolean;
}

const isCompressed = (file: string) => file.endsWith('.zst') || file.endsWith('.gz');

/**
 * Plain-text traces, split on newlines by hand so the byte offset of every line is known.
 * With `resume`, the first `resume.offset` bytes are only hashed: if they match the last
 * scan, rules run on the rest; if not, the caller scans the file again from the start.
 */
async function scanPlainFile(file: string, agent: string, location: string, rules: Registered[], out: Collector, resume?: Resume): Promise<Scanned> {
  const hash = createHash('sha256');
  let offset = 0; // bytes hashed, always ending at a newline
  let line = resume?.lines ?? 0;
  let read = 0;
  let pending: Buffer = Buffer.alloc(0);
  const skip = resume?.offset ?? 0;
  const emit = (buf: Buffer, from: number, to: number) => {
    const end = to > from && buf[to - 1] === 0x0d ? to - 1 : to;
    line++;
    read++;
    const target: Target = { kind: 'trace-line', agent, file, line, text: buf.toString('utf8', from, end), location };
    for (const r of rules) out.apply(r, target);
  };
  const stream = createReadStream(file);
  try {
    for await (const chunk of stream as AsyncIterable<Buffer>) {
      let buf = chunk;
      if (offset < skip) {
        const take = Math.min(skip - offset, buf.length);
        hash.update(buf.subarray(0, take));
        offset += take;
        buf = buf.subarray(take);
        if (offset < skip) continue;
        if (hash.copy().digest('hex') !== resume!.sha256) {
          stream.destroy();
          return { read: 0, mismatch: true };
        }
        if (buf.length === 0) continue;
      }
      if (pending.length > 0) buf = Buffer.concat([pending, buf]);
      let from = 0;
      for (let nl = buf.indexOf(0x0a); nl !== -1; nl = buf.indexOf(0x0a, from)) {
        emit(buf, from, nl);
        from = nl + 1;
      }
      if (from > 0) {
        hash.update(buf.subarray(0, from));
        offset += from;
      }
      pending = from === 0 ? buf : buf.subarray(from);
    }
  } catch {
    /* unreadable or vanished mid-scan: keep what we have, record nothing */
    return { read };
  }
  if (offset < skip) return { read: 0, mismatch: true }; // file shrank
  const complete = line;
  // A last line without a newline may still be being written: scan it now, and again next time.
  if (pending.length > 0) emit(pending, 0, pending.length);
  return { read, record: { sha256: hash.digest('hex'), offset, lines: complete } };
}

/** Compressed traces (Codex stores sessions as .jsonl.zst), decompressed on the fly; the hash covers the compressed bytes. */
async function scanCompressedFile(file: string, agent: string, location: string, rules: Registered[], out: Collector): Promise<Scanned> {
  const raw = createReadStream(file);
  const hash = createHash('sha256');
  raw.on('data', (c) => hash.update(c));
  let input: NodeJS.ReadableStream & { setEncoding(e: BufferEncoding): unknown };
  if (file.endsWith('.zst')) {
    if (typeof zlib.createZstdDecompress !== 'function') {
      raw.destroy();
      out.note('zstd', `Skipped .zst traces: Node ${process.versions.node} has no zstd support (needs 22.15+).`);
      return { read: 0 };
    }
    input = raw.pipe(zlib.createZstdDecompress());
  } else input = raw.pipe(zlib.createGunzip());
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
    return { read: line };
  }
  return { read: line, record: { sha256: hash.digest('hex'), lines: line } };
}

async function statOf(file: string): Promise<{ size: number; mtimeMs: number } | undefined> {
  try {
    const s = await stat(file);
    return { size: s.size, mtimeMs: s.mtimeMs };
  } catch {
    return undefined;
  }
}

/**
 * Scan one trace file, reusing the last scan when the file has not changed:
 *   same size and mtime        → skipped without reading;
 *   same SHA-256               → skipped after hashing (touched, not changed);
 *   plain-text log that grew   → only the new lines are scanned;
 *   anything else              → scanned again from the start.
 */
async function scanTraceFile(
  file: string,
  agent: string,
  ctx: ScanContext,
  rules: Registered[],
  out: Collector,
  cache?: TraceCache,
  rescan = false,
): Promise<{ read: number; cached: boolean }> {
  const location = tildify(file, ctx.home);
  const st = await statOf(file);
  if (!st) {
    if (cache) delete cache.files[file];
    return { read: 0, cached: false };
  }
  const sqlite = isSqliteFile(file);
  const wal = sqlite ? await statOf(`${file}-wal`) : undefined;
  const prev = cache && !rescan ? cache.files[file] : undefined;
  const reuse = prev && prev.agent === agent ? prev : undefined;
  const sameWal = (a?: { size: number; mtimeMs: number }, b?: { size: number; mtimeMs: number }) => (a?.size ?? -1) === (b?.size ?? -1) && (a?.mtimeMs ?? -1) === (b?.mtimeMs ?? -1);
  const keep = (r: ScannedFile) => {
    out.merge(r.findings);
    if (cache) cache.files[file] = { ...r, size: st.size, mtimeMs: st.mtimeMs, ...(wal ? { wal } : {}) };
    return { read: 0, cached: true };
  };

  if (reuse && reuse.size === st.size && reuse.mtimeMs === st.mtimeMs && sameWal(reuse.wal, wal)) return keep(reuse);

  let fileOut = out.child();
  let result: Scanned;
  if (sqlite) {
    const r = await scanSqliteFile(file, agent, location, rules, fileOut, reuse?.tables);
    if (r) for (const t of Object.values(r.tables)) fileOut.merge(t.findings);
    // The hash of the whole file is the hash of its table hashes.
    const sha256 = r ? createHash('sha256').update(Object.entries(r.tables).map(([n, t]) => `${n}:${t.maxRowid}:${t.sha256}`).sort().join('\n')).digest('hex') : '';
    result = { read: r?.lines ?? 0, record: r ? { sha256, lines: r.lines, tables: r.tables } : undefined };
  } else if (isCompressed(file)) {
    result = await scanCompressedFile(file, agent, location, rules, fileOut);
    if (reuse && result.record?.sha256 === reuse.sha256) {
      // Same bytes, new mtime: the findings are the ones already recorded.
      return { ...keep(reuse), read: result.read };
    }
  } else {
    const resume = reuse?.offset !== undefined && st.size >= reuse.offset ? { offset: reuse.offset, lines: reuse.lines, sha256: reuse.sha256 } : undefined;
    if (resume) {
      // Earlier lines keep their findings; a partial last line from the last scan is in the tail.
      result = await scanPlainFile(file, agent, location, rules, fileOut, resume);
      if (!result.mismatch && result.record) {
        if (result.read === 0 && result.record.offset === reuse!.offset) return keep(reuse!);
        // Earlier findings first, so a repeated secret keeps the location where it first appeared.
        const combined = out.child();
        combined.merge(reuse!.findings.filter((f) => !isPartialLine(f.finding, location, reuse!.lines)));
        combined.merge(fileOut.entries());
        fileOut = combined;
      } else fileOut = out.child();
    } else result = { read: 0, mismatch: true };
    if (result.mismatch) result = await scanPlainFile(file, agent, location, rules, fileOut);
  }

  const entries = fileOut.entries();
  out.merge(entries);
  if (cache) {
    if (result.record) cache.files[file] = { agent, size: st.size, mtimeMs: st.mtimeMs, ...(wal ? { wal } : {}), ...result.record, scannedAt: new Date().toISOString(), findings: entries };
    else delete cache.files[file];
  }
  return { read: result.read, cached: false };
}

/**
 * A finding the last scan made on a last line that had no newline yet. That line is read
 * again with the tail, so its old finding is dropped. Keyed findings (secrets) carry the
 * location of their first occurrence only; a repeat there may count once more.
 */
function isPartialLine(f: Finding, location: string, lines: number): boolean {
  return f.location === `${location}:${lines + 1}`;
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

export interface SqliteTables {
  /** Per table: the highest rowid scanned, the SHA-256 of every row up to it, and the table's findings. */
  [table: string]: { maxRowid: number; sha256: string; findings: CachedFinding[] };
}

function hashRow(hash: Hash, id: unknown, row: Record<string, unknown>): void {
  hash.update(String(id));
  for (const v of Object.values(row)) {
    hash.update('\x1f');
    if (v instanceof Uint8Array) hash.update(v);
    else hash.update(String(v));
  }
  hash.update('\x1e');
}

/**
 * SQLite traces, read-only. Tables with a rowid resume where the last scan stopped:
 * rows up to the recorded rowid are only hashed, and if they are unchanged, rules run
 * on the newer rows alone. A table whose old rows changed is scanned again in full.
 * Returns undefined when the database could not be read (so nothing is recorded for it).
 */
async function scanSqliteFile(
  file: string,
  agent: string,
  location: string,
  rules: Registered[],
  out: Collector,
  prev?: SqliteTables,
): Promise<{ lines: number; tables: SqliteTables } | undefined> {
  const sqlite = await loadSqlite();
  if (!sqlite) {
    out.note('sqlite', `Skipped SQLite traces: Node ${process.versions.node} has no node:sqlite (needs 22.13+).`);
    return undefined;
  }
  let db: InstanceType<SqliteModule['DatabaseSync']>;
  try {
    db = new sqlite.DatabaseSync(file, { readOnly: true });
  } catch {
    return undefined; // locked, encrypted or not a database
  }
  let lines = 0;
  let rows = 0;
  const tables: SqliteTables = {};
  let tableOut = out.child();
  const scanRow = (name: string, id: unknown, row: Record<string, unknown>) => {
    for (const [col, v] of Object.entries(row)) {
      if (col === '__malax_rowid') continue;
      const text = cellText(v);
      if (!text) continue;
      const section = `${name}.${col} row ${String(id)}`;
      let line = 0;
      for (const t of text.split('\n')) {
        line++;
        const target: Target = { kind: 'trace-line', agent, file, line, text: t, location, section };
        for (const r of rules) tableOut.apply(r, target);
      }
      lines += line;
    }
  };
  // Let the TUI repaint during big databases.
  const tick = async () => {
    if (++rows % 5000 === 0) await new Promise((r) => setImmediate(r));
  };
  try {
    const list = db.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_sqlx_%'").all() as Array<{ name: string; sql: string | null }>;
    for (const { name, sql } of list) {
      tableOut = out.child();
      if (/WITHOUT\s+ROWID/i.test(sql ?? '')) {
        let stmt;
        try {
          stmt = db.prepare(`SELECT * FROM ${quoteIdent(name)}`);
          stmt.setReadBigInts(true); // integers past 2^53 (nanosecond timestamps) would throw
        } catch {
          continue;
        }
        let ordinal = 0;
        for (const row of stmt.iterate() as Iterable<Record<string, unknown>>) {
          scanRow(name, ++ordinal, row);
          await tick();
        }
        tables[name] = { maxRowid: 0, sha256: '', findings: tableOut.entries() };
        continue;
      }
      let stmt;
      try {
        stmt = db.prepare(`SELECT rowid AS __malax_rowid, * FROM ${quoteIdent(name)} ORDER BY rowid`);
        stmt.setReadBigInts(true); // integers past 2^53 (nanosecond timestamps) would throw
      } catch {
        continue; // virtual tables without their module, etc.
      }
      const before = prev?.[name];
      const hash = createHash('sha256');
      let maxRowid = 0;
      let resumed = !before; // nothing to check: scan every row
      let full = false;
      for (const row of stmt.iterate() as Iterable<Record<string, unknown>>) {
        const id = Number(row.__malax_rowid);
        if (!resumed && id > before!.maxRowid) {
          if (hash.copy().digest('hex') !== before!.sha256) {
            full = true;
            break;
          }
          resumed = true;
        }
        hashRow(hash, id, row);
        maxRowid = id;
        if (resumed) scanRow(name, id, row);
        await tick();
      }
      if (!full && !resumed) {
        // No new rows: unchanged only if the old rows hash the same.
        if (hash.copy().digest('hex') === before!.sha256 && maxRowid === before!.maxRowid) {
          tables[name] = before!;
          continue;
        }
        full = true;
      }
      if (full) {
        // Old rows changed: scan the whole table again.
        tableOut = out.child();
        const again = createHash('sha256');
        maxRowid = 0;
        for (const row of stmt.iterate() as Iterable<Record<string, unknown>>) {
          const id = Number(row.__malax_rowid);
          hashRow(again, id, row);
          maxRowid = id;
          scanRow(name, id, row);
          await tick();
        }
        tables[name] = { maxRowid, sha256: again.digest('hex'), findings: tableOut.entries() };
        continue;
      }
      // Old rows unchanged: their findings stay, before the new rows' (a repeated secret keeps its first place).
      const merged = out.child();
      if (before) merged.merge(before.findings);
      merged.merge(tableOut.entries());
      tables[name] = { maxRowid, sha256: hash.digest('hex'), findings: merged.entries() };
    }
  } catch (e) {
    out.note(`sqlite:${file}`, `${location}: ${(e as Error).message}`);
    return undefined;
  } finally {
    db.close();
  }
  return { lines, tables };
}

/** Bump when the way traces are read or findings are recorded changes. */
const TRACE_FORMAT = 2;

/**
 * Fingerprint of everything that decides a trace file's findings: the rules (their code
 * included), plugin versions, scanned categories and the language findings are written in.
 */
export function traceRulesFingerprint(rules: Registered[], registry: Registry, categories: Set<Category>): string {
  const versions = new Map(registry.plugins.map((p) => [p.name, p.version ?? '']));
  const parts = rules.map(({ rule, plugin }) => `${plugin}@${versions.get(plugin)}:${rule.id}:${rule.severity}:${rule.category ?? ''}:${shortHash(String(rule.check))}`);
  return shortHash([TRACE_FORMAT, getLocale(), [...categories].sort().join(','), ...parts.sort()].join('\n'));
}

export async function runScan(ctx: ScanContext, plugins: MalaxPlugin[], options: ScanOptions = {}, onEvent: (e: ScanEvent) => void = () => {}): Promise<ScanResult> {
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
  onEvent({ type: 'agents', agents: agents.map((a) => ({ id: a.id, name: a.name, ...(a.kind ? { kind: a.kind } : {}) })) });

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
  let traceCached = 0;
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
    const cache = options.traceCache;
    if (cache) {
      const fp = traceRulesFingerprint(traceRules, registry, categories);
      if (cache.rules !== fp) {
        cache.rules = fp;
        cache.files = {};
      }
    }
    let done = 0;
    for (const { file, agent } of files) {
      if (traceRules.length > 0) {
        const r = await scanTraceFile(file, agent, ctx, traceRules, out, cache, options.rescan);
        traceLines += r.read;
        if (r.cached) traceCached++;
      }
      done++;
      onEvent({ type: 'progress', category: 'traces', done, total: files.length });
    }
    // Forget files the scanned agents no longer list (deleted sessions, rotated logs).
    if (cache) {
      const listed = new Set(files.map((f) => f.file));
      const scanned = new Set(agents.map((a) => a.id));
      for (const [file, rec] of Object.entries(cache.files)) if (!listed.has(file) && scanned.has(rec.agent)) delete cache.files[file];
    }
    onEvent({ type: 'stage', category: 'traces', status: 'done', count: counts('traces') });
  }

  const findings = out.findings();
  return {
    findings,
    score: score(findings),
    agents: agents.map((a) => ({ id: a.id, name: a.name, ...(a.kind ? { kind: a.kind } : {}) })),
    plugins: registry.plugins,
    hooks: hookSummary(agents, targets, ctx),
    stats: { targets: targets.length, traceFiles, traceLines, traceCached, rules: registry.ruleCount },
    errors: out.errors,
    durationMs: Date.now() - started,
  };
}
