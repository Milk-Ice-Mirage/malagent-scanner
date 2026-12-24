import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { definePlugin, defineRule, type MalaxPlugin, type PackageTarget, type Severity } from '../../types.js';
import { tr } from '../../i18n/index.js';
import { fixedVersion, isAffected, mergeDbs, type Advisory, type AdvisoryDb } from './osv.js';
import snapshot from '../../data/osv-snapshot.json' with { type: 'json' };

/** Where `malax update-db` stores fresher advisories. */
export function cacheFile(home: string): string {
  return join(home, '.cache', 'malax', 'osv.json');
}

function readCache(home: string): AdvisoryDb | undefined {
  try {
    return JSON.parse(readFileSync(cacheFile(home), 'utf8')) as AdvisoryDb;
  } catch {
    return undefined;
  }
}

const SEVERITY: Record<string, Severity> = { CRITICAL: 'high', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
const RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1 };

/** The id people search for: the CVE alias when there is one. */
export function displayId(a: Advisory): string {
  return a.aliases.find((x) => x.startsWith('CVE-')) ?? a.id;
}

export interface DbInfo {
  advisories: number;
  snapshotFetched: string;
  cacheFetched?: string;
}

export function createCvePlugin(home: string, extra?: AdvisoryDb): MalaxPlugin & { db: DbInfo } {
  const cache = readCache(home);
  const advisories = mergeDbs(snapshot as AdvisoryDb, cache, extra);
  const index = new Map<string, Array<{ advisory: Advisory; entry: Advisory['affected'][number] }>>();
  for (const advisory of advisories) {
    for (const entry of advisory.affected) {
      const k = `${entry.ecosystem}:${entry.name}`;
      if (!index.has(k)) index.set(k, []);
      index.get(k)!.push({ advisory, entry });
    }
  }

  const check = (t: PackageTarget) => {
    if (!t.version) return false;
    const hits = (index.get(`${t.ecosystem}:${t.name}`) ?? []).filter(({ entry }) => isAffected(t.version!, entry));
    if (hits.length === 0) return false;
    hits.sort((a, b) => (RANK[b.advisory.severity ?? ''] ?? 0) - (RANK[a.advisory.severity ?? ''] ?? 0));

    const top = hits[0]!.advisory;
    const severity = SEVERITY[top.severity ?? ''] ?? 'medium';
    const pkg = t.name;
    const title =
      hits.length === 1
        ? tr('MALAX-V001.title.one', '{pkg} {version} is affected by {id}', { pkg, version: t.version, id: displayId(top) })
        : tr('MALAX-V001.title.many', '{pkg} {version} has {count} known vulnerabilities', { pkg, version: t.version, count: hits.length });
    const shown = hits.slice(0, 3).map(({ advisory: a }) => `${displayId(a)}${a.severity ? ` (${a.severity.toLowerCase()})` : ''}`);
    const evidence = shown.join(', ') + (hits.length > 3 ? ` +${hits.length - 3}` : '');
    const why = hits
      .slice(0, 3)
      .map(({ advisory: a }) => `${displayId(a)}: ${a.summary} (${a.url})`)
      .join('\n');

    const fixes = hits.map(({ entry }) => fixedVersion(entry));
    const allFixed = fixes.every(Boolean);
    const target = fixes.filter((x): x is string => !!x).sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).pop();
    let fix = allFixed && target ? tr('MALAX-V001.fix.upgrade', 'Upgrade {pkg} to {fixed} or later.', { pkg, fixed: target }) : tr('MALAX-V001.fix.none', 'Not every advisory has a fixed release. Upgrade to the latest version, and remove or replace {pkg} if the advisory affects how you use it.', { pkg });
    if (t.versionSource === 'npx-cache') fix += ` ${tr('MALAX-V001.fix.npx', 'The version was read from the npx cache: pin an exact version in the MCP config so you know what runs.')}`;

    const ids = hits.flatMap(({ advisory: a }) => [displayId(a), ...(a.id !== displayId(a) ? [a.id] : [])]);
    return { severity, title, evidence, why, fix, key: `${t.ecosystem}:${pkg}@${t.version}`, refs: { advisories: [...new Set(ids)], cwe: [...new Set(hits.flatMap(({ advisory: a }) => a.cwe))] } };
  };

  return Object.assign(
    definePlugin({
      name: 'malax:cve',
      rules: [
        defineRule({
          id: 'MALAX-V001',
          kind: 'package',
          severity: 'high',
          title: 'Package version with known vulnerabilities',
          why: 'The installed version is listed in public vulnerability advisories (OSV, GitHub Security Advisories, MCP vulnerability-db).',
          fix: 'Upgrade to a fixed version.',
          refs: { owaspAsi: ['ASI04'], owaspMcp: ['MCP04'], cwe: ['CWE-1395'] },
          check,
        }),
      ],
    }),
    { db: { advisories: advisories.length, snapshotFetched: (snapshot as AdvisoryDb).meta.fetched, cacheFetched: cache?.meta.fetched } },
  );
}
