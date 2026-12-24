import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Finding } from './types.js';

/**
 * Local state kept between scans, under $XDG_STATE_HOME/malax (default ~/.local/state/malax):
 *
 *   scanned.json  every trace file already scanned: size, mtime, SHA-256 and its findings,
 *                 so unchanged files are skipped and append-only logs only scan their new tail.
 *   risks.json    the risk register: every finding seen, when, and what you decided about it.
 *
 * Both hold masked findings only (never a secret value) and are written with mode 0600.
 */
export function stateDir(home: string): string {
  const xdg = home === process.env.HOME ? process.env.XDG_STATE_HOME : undefined;
  return join(xdg || join(home, '.local', 'state'), 'malax');
}

function readState<T>(file: string, version: number): T | undefined {
  try {
    const doc = JSON.parse(readFileSync(file, 'utf8')) as { version?: number };
    return doc.version === version ? (doc as T) : undefined;
  } catch {
    return undefined;
  }
}

function writeState(file: string, doc: unknown): void {
  const dir = join(file, '..');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(doc), { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, file);
}

// ---------------------------------------------------------------------------
// Scanned trace files
// ---------------------------------------------------------------------------

/** A finding as it was recorded for one file, with the key it dedupes on across files. */
export interface CachedFinding {
  dedupe: string;
  finding: Finding;
}

export interface ScannedFile {
  agent: string;
  size: number;
  mtimeMs: number;
  /** SHA-256 of the scanned bytes: the whole file; for a plain-text log, up to the last complete line; for SQLite, of the table hashes. */
  sha256: string;
  /** For plain-text logs: bytes and lines up to the last complete line, where the next scan resumes when the file grows. */
  offset?: number;
  lines: number;
  /** SQLite: per table, the highest rowid scanned and a hash of the rows up to it. */
  tables?: Record<string, { maxRowid: number; sha256: string; findings: CachedFinding[] }>;
  /** Size and mtime of the SQLite write-ahead log, which holds changes not yet in the main file. */
  wal?: { size: number; mtimeMs: number };
  scannedAt: string;
  findings: CachedFinding[];
}

export interface TraceCache {
  version: 1;
  /** Fingerprint of the trace rules: when rules change, every file is scanned again. */
  rules: string;
  files: Record<string, ScannedFile>;
}

const SCANNED = 'scanned.json';

/** Load the scan records. The scan itself drops them when the rules have changed since. */
export function loadTraceCache(dir: string): TraceCache {
  return readState<TraceCache>(join(dir, SCANNED), 1) ?? { version: 1, rules: '', files: {} };
}

export function saveTraceCache(dir: string, cache: TraceCache): void {
  writeState(join(dir, SCANNED), cache);
}

// ---------------------------------------------------------------------------
// Risk register
// ---------------------------------------------------------------------------

export type RiskStatus = 'open' | 'accepted' | 'ignored' | 'resolved';

export interface Risk {
  id: string;
  rule: string;
  severity: Finding['severity'];
  category: Finding['category'];
  agent: string;
  title: string;
  location: string;
  status: RiskStatus;
  firstSeen: string;
  lastSeen: string;
  /** Why it was accepted or ignored. */
  reason?: string;
  /** Acceptance expires on this date (YYYY-MM-DD) and the risk is open again. */
  until?: string;
  decidedAt?: string;
  resolvedAt?: string;
}

export interface RiskRegister {
  version: 1;
  risks: Record<string, Risk>;
}

const RISKS = 'risks.json';

export function loadRisks(dir: string): RiskRegister {
  return readState<RiskRegister>(join(dir, RISKS), 1) ?? { version: 1, risks: {} };
}

export function saveRisks(dir: string, reg: RiskRegister): void {
  writeState(join(dir, RISKS), reg);
}

const today = (now: Date) => now.toISOString().slice(0, 10);

/** Whether an acceptance is still in force. */
export function acceptanceActive(r: Risk, now = new Date()): boolean {
  return r.status === 'accepted' && (!r.until || r.until >= today(now));
}

export interface RiskUpdate {
  /** Findings with `status` set from the register. */
  findings: Finding[];
  /** Risks that were open last time and are gone now. */
  resolved: Risk[];
}

/**
 * Record this scan's findings in the register and label each one:
 * new (first time seen), open, accepted or ignored. A risk that was open
 * and is no longer found is marked resolved, but only when the scan covered
 * its agent and category, so a partial scan (`malax hooks`) resolves nothing else.
 */
export function updateRisks(reg: RiskRegister, findings: Finding[], scope: { agents: string[]; categories: string[] }, now = new Date()): RiskUpdate {
  const stamp = now.toISOString();
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    seen.add(f.id);
    const prev = reg.risks[f.id];
    const risk: Risk = {
      ...(prev ?? { firstSeen: stamp, status: 'open' as RiskStatus }),
      id: f.id,
      rule: f.rule,
      severity: f.severity,
      category: f.category,
      agent: f.agent,
      title: f.title,
      location: f.location,
      lastSeen: stamp,
    };
    if (risk.status === 'resolved') {
      risk.status = 'open';
      delete risk.resolvedAt;
    }
    if (risk.status === 'accepted' && !acceptanceActive(risk, now)) {
      risk.status = 'open';
      delete risk.until;
    }
    reg.risks[f.id] = risk;
    const status: Finding['status'] = !prev || prev.status === 'resolved' ? 'new' : risk.status === 'accepted' ? 'accepted' : risk.status === 'ignored' ? 'ignored' : 'open';
    out.push({ ...f, status, ...(risk.reason && (status === 'accepted' || status === 'ignored') ? { statusReason: risk.reason } : {}) });
  }
  const resolved: Risk[] = [];
  const agents = new Set(scope.agents);
  const categories = new Set(scope.categories);
  for (const r of Object.values(reg.risks)) {
    if (seen.has(r.id) || r.status === 'resolved' || !agents.has(r.agent) || !categories.has(r.category)) continue;
    if (r.status === 'open') resolved.push(r);
    r.status = 'resolved';
    r.resolvedAt = stamp;
  }
  return { findings: out, resolved };
}

/** Findings that count against the score and --fail-on: everything you have not accepted or ignored. */
export function activeFindings(findings: Finding[]): Finding[] {
  return findings.filter((f) => f.status !== 'accepted' && f.status !== 'ignored');
}

/** Match risk ids by prefix, as `git` does with commits. */
export function findRisks(reg: RiskRegister, ids: string[]): { found: Risk[]; missing: string[]; ambiguous: string[] } {
  const all = Object.values(reg.risks);
  const found: Risk[] = [];
  const missing: string[] = [];
  const ambiguous: string[] = [];
  for (const id of ids) {
    const exact = reg.risks[id];
    const hits = exact ? [exact] : all.filter((r) => r.id.toLowerCase().startsWith(id.toLowerCase()));
    if (hits.length === 1) found.push(hits[0]!);
    else if (hits.length === 0) missing.push(id);
    else ambiguous.push(id);
  }
  return { found, missing, ambiguous };
}
