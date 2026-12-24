import type { AnyRule, Category, MalaxPlugin, Refs, Severity, Target, TargetKind } from '../types.js';
import { maskAll } from '../rules/secrets.js';
import { truncate } from '../util.js';

/**
 * A JSON rule pack: regex rules only, no code execution.
 *
 * {
 *   "name": "acme-rules",
 *   "rules": [
 *     { "id": "ACME-001", "kind": "command", "severity": "high",
 *       "title": "Hook calls internal paste service", "pattern": "paste\\.acme\\.dev",
 *       "why": "...", "fix": "..." }
 *   ]
 * }
 */
export interface DeclarativeRule {
  id: string;
  kind: TargetKind;
  severity: Severity;
  title: string;
  why: string;
  fix: string;
  category?: Category;
  /** Regular expression source. */
  pattern: string;
  /** Regex flags, e.g. "i". */
  flags?: string;
  /** For kind "mcp-server": which field to match. Defaults to the launch command line. */
  field?: 'command' | 'url' | 'name' | 'env' | 'headers';
  /** Taxonomy cross-references: { "ave": [...], "owaspAsi": [...], "owaspMcp": [...], "cwe": [...] } */
  refs?: Refs;
  /** Translations: { "zh-CN": { "title": "…", "why": "…", "fix": "…" } } */
  i18n?: Record<string, { title?: string; why?: string; fix?: string }>;
}

export interface DeclarativePack {
  name: string;
  version?: string;
  rules: DeclarativeRule[];
}

const KINDS: TargetKind[] = ['command', 'mcp-server', 'settings', 'instruction', 'plugin', 'package', 'trace-line', 'tool'];
const SEVERITIES: Severity[] = ['high', 'medium', 'low'];

/** The text a declarative rule matches against, per target kind. */
function subject(t: Target, field?: DeclarativeRule['field']): string {
  switch (t.kind) {
    case 'command':
      return t.command;
    case 'mcp-server':
      if (field === 'url') return t.url ?? '';
      if (field === 'name') return t.name;
      if (field === 'env') return JSON.stringify(t.env ?? {});
      if (field === 'headers') return JSON.stringify(t.headers ?? {});
      return [t.command, ...(t.args ?? [])].filter(Boolean).join(' ');
    case 'settings':
      return JSON.stringify(t.data);
    case 'instruction':
      return t.text;
    case 'plugin':
      return [t.name, t.source].filter(Boolean).join(' ');
    case 'package':
      return `${t.ecosystem}:${t.name}${t.version ? `@${t.version}` : ''}`;
    case 'trace-line':
      return t.text;
    case 'tool':
      return [t.id, t.name, ...t.network.map((n) => n.host)].join(' ');
  }
}

export function validatePack(raw: unknown, origin: string): DeclarativePack {
  const fail = (msg: string): never => {
    throw new Error(`Invalid rule pack ${origin}: ${msg}`);
  };
  if (typeof raw !== 'object' || raw === null) fail('not an object');
  const pack = raw as Partial<DeclarativePack>;
  if (typeof pack.name !== 'string' || !pack.name) fail('missing "name"');
  if (!Array.isArray(pack.rules)) fail('missing "rules" array');
  pack.rules!.forEach((r, i) => {
    const where = `rules[${i}]`;
    for (const k of ['id', 'title', 'why', 'fix', 'pattern'] as const) {
      if (typeof r[k] !== 'string' || !r[k]) fail(`${where}.${k} must be a non-empty string`);
    }
    if (!KINDS.includes(r.kind)) fail(`${where}.kind must be one of ${KINDS.join(', ')}`);
    if (!SEVERITIES.includes(r.severity)) fail(`${where}.severity must be one of ${SEVERITIES.join(', ')}`);
    try {
      new RegExp(r.pattern, r.flags);
    } catch (e) {
      fail(`${where}.pattern is not a valid regex: ${(e as Error).message}`);
    }
  });
  return pack as DeclarativePack;
}

export function compilePack(pack: DeclarativePack): MalaxPlugin {
  const messages: Record<string, Record<string, string>> = {};
  for (const r of pack.rules) {
    for (const [locale, t] of Object.entries(r.i18n ?? {})) {
      const m = (messages[locale] ??= {});
      for (const field of ['title', 'why', 'fix'] as const) if (t[field]) m[`${r.id}.${field}`] = t[field]!;
    }
  }
  const rules = pack.rules.map((r) => {
    const re = new RegExp(r.pattern, (r.flags ?? '').replace('g', ''));
    return {
      id: r.id,
      kind: r.kind,
      severity: r.severity,
      title: r.title,
      why: r.why,
      fix: r.fix,
      category: r.category,
      refs: r.refs,
      check: (t: Target) => {
        const m = re.exec(subject(t, r.field));
        return m ? { evidence: truncate(maskAll(m[0])) } : false;
      },
    } as AnyRule;
  });
  return { name: pack.name, version: pack.version, rules, messages };
}
