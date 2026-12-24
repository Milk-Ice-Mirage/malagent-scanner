/**
 * OSV advisory data: types, fetching (only from `mala update-db` and the build
 * script — scans never touch the network), and version matching.
 */
import semver from 'semver';

export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  /** CRITICAL / HIGH / MODERATE / LOW, when the source provides it. */
  severity?: string;
  cvss?: string;
  cwe: string[];
  published?: string;
  modified?: string;
  url: string;
  /** Where the record came from: "osv" or "mcp-vulndb". */
  source: string;
  affected: Array<{ ecosystem: string; name: string; ranges: Array<{ type: string; events: OsvEvent[] }>; versions?: string[] }>;
}

export interface AdvisoryDb {
  meta: { fetched: string; sources: string[]; packages: number; advisories: number };
  advisories: Advisory[];
}

export interface PackageRef {
  ecosystem: string;
  name: string;
}

/**
 * Packages from the AI-agent ecosystem that ship in the bundled snapshot:
 * agent CLIs, MCP SDKs, popular MCP servers and bridges.
 */
export const CURATED_PACKAGES: PackageRef[] = [
  ...[
    '@anthropic-ai/claude-code',
    '@anthropic-ai/sdk',
    '@openai/codex',
    '@google/gemini-cli',
    '@modelcontextprotocol/sdk',
    '@modelcontextprotocol/inspector',
    '@modelcontextprotocol/server-filesystem',
    '@modelcontextprotocol/server-github',
    '@modelcontextprotocol/server-memory',
    '@modelcontextprotocol/server-everything',
    '@modelcontextprotocol/server-puppeteer',
    '@modelcontextprotocol/server-brave-search',
    '@modelcontextprotocol/server-postgres',
    '@modelcontextprotocol/server-slack',
    '@modelcontextprotocol/server-gdrive',
    '@modelcontextprotocol/server-sequential-thinking',
    'mcp-remote',
    'mcp-proxy',
    '@playwright/mcp',
    '@executeautomation/playwright-mcp-server',
    '@browsermcp/mcp',
    '@upstash/context7-mcp',
    '@notionhq/notion-mcp-server',
    '@supabase/mcp-server-supabase',
    '@sentry/mcp-server',
    '@stripe/mcp',
    '@cloudflare/mcp-server-cloudflare',
    '@heroku/mcp-server',
    '@azure/mcp',
    '@wonderwhy-er/desktop-commander',
    '@cyanheads/git-mcp-server',
    'chrome-devtools-mcp',
    'figma-developer-mcp',
    'firecrawl-mcp',
    'mcp-server-kubernetes',
    'task-master-ai',
    'fastmcp',
  ].map((name) => ({ ecosystem: 'npm', name })),
  ...['mcp', 'fastmcp', 'mcp-server-fetch', 'mcp-server-git', 'mcp-server-time', 'mcp-server-sqlite', 'mcp-server-qdrant', 'mcp-atlassian', 'mcp-proxy', 'aider-chat', 'open-interpreter'].map((name) => ({ ecosystem: 'PyPI', name })),
];

const OSV_API = 'https://api.osv.dev/v1';
const MCP_VULNDB_TREE = 'https://api.github.com/repos/ModelContextProtocol-Security/vulnerability-db/git/trees/main?recursive=1';
const MCP_VULNDB_RAW = 'https://raw.githubusercontent.com/ModelContextProtocol-Security/vulnerability-db/main/';

interface RawOsv {
  id: string;
  aliases?: string[] | null;
  summary?: string;
  details?: string;
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string; cwe_ids?: string[] };
  published?: string;
  modified?: string;
  references?: Array<{ type: string; url: string }>;
  affected?: Array<{ package?: { ecosystem?: string; name?: string }; ranges?: Array<{ type: string; events: OsvEvent[] }>; versions?: string[] }>;
}

function trim(raw: RawOsv, source: string, wanted?: Set<string>): Advisory {
  const affected = (raw.affected ?? [])
    .filter((a) => a.package?.ecosystem && a.package?.name && (!wanted || wanted.has(`${a.package.ecosystem}:${a.package.name}`)))
    .map((a) => ({
      ecosystem: a.package!.ecosystem!,
      name: a.package!.name!,
      ranges: (a.ranges ?? []).filter((r) => r.type === 'SEMVER' || r.type === 'ECOSYSTEM'),
      ...(a.versions?.length && !(a.ranges ?? []).length ? { versions: a.versions } : {}),
    }));
  const advisoryUrl = raw.references?.find((r) => r.type === 'ADVISORY')?.url;
  return {
    id: raw.id,
    aliases: raw.aliases ?? [],
    summary: (raw.summary || raw.details || '').split('\n')[0]!.slice(0, 200),
    severity: raw.database_specific?.severity,
    cvss: raw.severity?.find((s) => s.type.startsWith('CVSS'))?.score,
    cwe: raw.database_specific?.cwe_ids ?? [],
    published: raw.published,
    modified: raw.modified,
    url: advisoryUrl ?? `https://osv.dev/vulnerability/${raw.id}`,
    source,
    affected,
  };
}

async function getJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { ...init, headers: { 'user-agent': 'malagent-scanner', 'content-type': 'application/json', ...(init?.headers ?? {}) } });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText} for ${url}`);
  return (await res.json()) as T;
}

/** Fetch advisories for packages from OSV.dev (GitHub advisories, PYSEC, …) and the MCP vulnerability-db. */
export async function fetchAdvisories(packages: PackageRef[], onProgress?: (msg: string) => void): Promise<AdvisoryDb> {
  const wanted = new Set(packages.map((p) => `${p.ecosystem}:${p.name}`));
  const ids = new Set<string>();
  for (let i = 0; i < packages.length; i += 100) {
    const batch = packages.slice(i, i + 100);
    const res = await getJson<{ results: Array<{ vulns?: Array<{ id: string }> }> }>(`${OSV_API}/querybatch`, {
      method: 'POST',
      body: JSON.stringify({ queries: batch.map((p) => ({ package: p })) }),
    });
    for (const r of res.results) for (const v of r.vulns ?? []) ids.add(v.id);
  }
  onProgress?.(`OSV: ${ids.size} advisories for ${packages.length} packages`);

  const advisories: Advisory[] = [];
  const list = [...ids];
  const CONCURRENCY = 8;
  for (let i = 0; i < list.length; i += CONCURRENCY) {
    const chunk = await Promise.all(list.slice(i, i + CONCURRENCY).map((id) => getJson<RawOsv>(`${OSV_API}/vulns/${encodeURIComponent(id)}`)));
    for (const raw of chunk) {
      const a = trim(raw, 'osv', wanted);
      if (a.affected.length > 0) advisories.push(a);
    }
  }

  const sources = ['https://osv.dev'];
  try {
    const tree = await getJson<{ tree: Array<{ path: string }> }>(MCP_VULNDB_TREE);
    const files = tree.tree.map((t) => t.path).filter((p) => /^advisories\/.*\.json$/.test(p));
    for (const f of files) advisories.push(trim(await getJson<RawOsv>(MCP_VULNDB_RAW + f), 'mcp-vulndb'));
    sources.push('https://github.com/ModelContextProtocol-Security/vulnerability-db');
    onProgress?.(`MCP vulnerability-db: ${files.length} advisories`);
  } catch (e) {
    onProgress?.(`MCP vulnerability-db skipped: ${(e as Error).message}`);
  }

  advisories.sort((a, b) => a.id.localeCompare(b.id));
  return { meta: { fetched: new Date().toISOString(), sources, packages: packages.length, advisories: advisories.length }, advisories };
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

function cmp(a: string, b: string): number {
  if (a === '0') return b === '0' ? 0 : -1;
  if (b === '0') return 1;
  const va = semver.valid(a) ?? semver.coerce(a, { loose: true })?.version;
  const vb = semver.valid(b) ?? semver.coerce(b, { loose: true })?.version;
  if (!va || !vb) return a.localeCompare(b, undefined, { numeric: true });
  return semver.compare(va, vb);
}

/** Whether `version` falls in an OSV affected entry (SEMVER / ECOSYSTEM ranges, or an explicit version list). */
export function isAffected(version: string, entry: Advisory['affected'][number]): boolean {
  if (entry.versions?.includes(version)) return true;
  for (const range of entry.ranges) {
    const events = range.events;
    for (let i = 0; i < events.length; i++) {
      const intro = events[i]!.introduced;
      if (intro === undefined) continue;
      if (cmp(version, intro) < 0) continue;
      // Find the end of this interval.
      let affected = true;
      for (let j = i + 1; j < events.length; j++) {
        const e = events[j]!;
        if (e.introduced !== undefined) break;
        if (e.fixed !== undefined && cmp(version, e.fixed) >= 0) affected = false;
        if (e.last_affected !== undefined && cmp(version, e.last_affected) > 0) affected = false;
        if (e.limit !== undefined && cmp(version, e.limit) >= 0) affected = false;
        break;
      }
      if (affected) return true;
    }
  }
  return false;
}

/** Version to upgrade to: the highest "fixed" event for this package, if any. */
export function fixedVersion(entry: Advisory['affected'][number]): string | undefined {
  const fixed = entry.ranges.flatMap((r) => r.events.map((e) => e.fixed).filter((x): x is string => !!x));
  return fixed.sort(cmp).pop();
}

export function mergeDbs(...dbs: Array<AdvisoryDb | undefined>): Advisory[] {
  const byId = new Map<string, Advisory>();
  for (const db of dbs) {
    for (const a of db?.advisories ?? []) {
      const prev = byId.get(a.id);
      if (!prev || (a.modified ?? '') >= (prev.modified ?? '')) byId.set(a.id, a);
    }
  }
  return [...byId.values()];
}
