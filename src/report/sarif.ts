import type { AnyRule, Finding, MalaxPlugin, Refs, Severity } from '../types.js';
import type { ScanResult } from '../engine.js';
import { TAXONOMIES } from '../standards.js';
import { tr } from '../i18n/index.js';

/**
 * SARIF 2.1.0 output (https://docs.oasis-open.org/sarif/sarif/v2.1.0/).
 *
 * - Rules carry `relationships` to taxa in AVE, OWASP ASI, OWASP MCP Top 10 and CWE,
 *   declared under `runs[].taxonomies`.
 * - `security-severity` lets GitHub code scanning rank results.
 * - Paths under the home directory use `uriBaseId: "HOME"` without revealing the home path.
 */

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { high: 'error', medium: 'warning', low: 'note' };
const SECURITY_SEVERITY: Record<Severity, string> = { high: '8.0', medium: '5.0', low: '2.0' };

interface ParsedLocation {
  uri: string;
  uriBaseId?: string;
  line?: number;
  /** JSON path or other detail after "→". */
  detail?: string;
}

/** "~/.claude/settings.json → hooks.Stop[0]" or "~/.claude/skills/x/SKILL.md:12". */
export function parseLocation(location: string): ParsedLocation {
  const [pathPart = '', detail] = location.split(' → ');
  const m = pathPart.match(/^(.*?):(\d+)$/);
  const path = m ? m[1]! : pathPart;
  const line = m ? Number(m[2]) : undefined;
  const encode = (p: string) => p.split('/').map(encodeURIComponent).join('/');
  if (path.startsWith('~/')) return { uri: encode(path.slice(2)), uriBaseId: 'HOME', line, detail };
  if (path.startsWith('/')) return { uri: `file://${encode(path)}`, line, detail };
  return { uri: encode(path), line, detail };
}

function relationships(refs: Refs | undefined) {
  const out: object[] = [];
  for (const { key, taxonomy } of TAXONOMIES) {
    for (const id of refs?.[key] ?? []) {
      out.push({ target: { id, toolComponent: { name: taxonomy.name } }, kinds: ['relevant'] });
    }
  }
  return out;
}

function tags(refs: Refs | undefined): string[] {
  const t = ['security'];
  for (const { key } of TAXONOMIES) for (const id of refs?.[key] ?? []) t.push(id);
  for (const id of refs?.advisories ?? []) t.push(id);
  return t;
}

export function renderSarif(result: ScanResult, findings: Finding[], plugins: MalaxPlugin[], version: string): object {
  const rules: AnyRule[] = plugins.flatMap((p) => p.rules ?? []);
  const used = new Set(findings.map((f) => f.rule));
  const ruleList = rules.filter((r) => used.has(r.id));
  const ruleIndex = new Map(ruleList.map((r, i) => [r.id, i]));

  // Only declare taxa that are actually referenced.
  const referenced = new Map<string, Set<string>>();
  for (const r of ruleList) {
    for (const { key, taxonomy } of TAXONOMIES) {
      for (const id of r.refs?.[key] ?? []) {
        if (!referenced.has(taxonomy.name)) referenced.set(taxonomy.name, new Set());
        referenced.get(taxonomy.name)!.add(id);
      }
    }
  }
  const taxonomies = TAXONOMIES.filter(({ taxonomy }) => referenced.has(taxonomy.name)).map(({ taxonomy }) => ({
    name: taxonomy.name,
    organization: taxonomy.organization,
    ...(taxonomy.version ? { version: taxonomy.version } : {}),
    informationUri: taxonomy.informationUri,
    isComprehensive: false,
    taxa: [...referenced.get(taxonomy.name)!].sort().map((id) => ({
      id,
      ...(taxonomy.names[id] ? { name: taxonomy.names[id], shortDescription: { text: taxonomy.names[id] } } : {}),
      ...(taxonomy.entryUri ? { helpUri: taxonomy.entryUri(id) } : {}),
    })),
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'malax',
            fullName: 'malax (malicious agent x-ray)',
            version,
            semanticVersion: version,
            informationUri: 'https://github.com/Milk-Ice-Mirage/malax',
            rules: ruleList.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: tr(`${r.id}.title`, r.title) },
              fullDescription: { text: tr(`${r.id}.why`, r.why) },
              help: { text: tr(`${r.id}.fix`, r.fix) },
              defaultConfiguration: { level: LEVEL[r.severity] },
              properties: { tags: tags(r.refs), 'security-severity': SECURITY_SEVERITY[r.severity], kind: r.kind },
              relationships: relationships(r.refs),
            })),
          },
        },
        taxonomies,
        originalUriBaseIds: { HOME: { description: { text: "The user's home directory" } } },
        results: findings.map((f) => {
          const loc = parseLocation(f.location);
          return {
            ruleId: f.rule,
            ...(ruleIndex.has(f.rule) ? { ruleIndex: ruleIndex.get(f.rule) } : {}),
            level: LEVEL[f.severity],
            message: { text: f.evidence ? `${f.title}: ${f.evidence}` : f.title },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: loc.uri, ...(loc.uriBaseId ? { uriBaseId: loc.uriBaseId } : {}) },
                  ...(loc.line ? { region: { startLine: loc.line } } : {}),
                },
                ...(loc.detail ? { logicalLocations: [{ fullyQualifiedName: loc.detail, kind: 'member' }] } : {}),
              },
            ],
            partialFingerprints: { malaxFindingId: f.id },
            ...(f.status === 'accepted' || f.status === 'ignored'
              ? { suppressions: [{ kind: 'external', status: 'accepted', ...(f.statusReason ? { justification: f.statusReason } : {}) }] }
              : {}),
            ...(f.status ? { baselineState: f.status === 'new' ? 'new' : 'unchanged' } : {}),
            properties: { severity: f.severity, category: f.category, agent: f.agent, plugin: f.plugin, occurrences: f.occurrences, 'security-severity': SECURITY_SEVERITY[f.severity], tags: tags(f.refs), refs: f.refs },
          };
        }),
        invocations: [{ executionSuccessful: result.errors.length === 0, toolExecutionNotifications: result.errors.map((e) => ({ level: 'warning', message: { text: e } })) }],
      },
    ],
  };
}
