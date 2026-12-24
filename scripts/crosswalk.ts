/**
 * Generate crosswalks/mala-to-ave.json in the AVE project's scanner crosswalk
 * format (https://github.com/aveproject/ave/tree/main/crosswalks), from the
 * refs declared on the built-in rules.
 *
 *   npm run crosswalk
 */
import { writeFileSync } from 'node:fs';
import { corePlugin } from '../src/core.js';
import { avePlugin } from '../src/plugins/builtin/ave.js';
import { AVE } from '../src/standards.js';
import pkg from '../package.json' with { type: 'json' };

const AVE_RELEASE = '1.3.0';
const AVE_RECORD_COUNT = 89;

const rules = [...(corePlugin.rules ?? []), ...(avePlugin.rules ?? [])];
const byAve = new Map<string, string[]>();
for (const r of rules) {
  for (const id of r.refs?.ave ?? []) {
    byAve.set(id, [...(byAve.get(id) ?? []), r.id]);
  }
}
const mapped = rules.filter((r) => (r.refs?.ave?.length ?? 0) > 0);
const unmapped = rules.filter((r) => !(r.refs?.ave?.length ?? 0));

const doc = {
  $schema: 'https://aveproject.org/schema/crosswalk-1.0.0.schema.json',
  source: {
    tool: 'mala',
    vendor: 'Milk-Ice-Mirage',
    version: pkg.version,
    url: 'https://github.com/Milk-Ice-Mirage/malagent-scanner',
    license: 'MIT',
    tool_class: 'local static auditor of installed AI-agent configuration, extensions and traces',
    rules_total: rules.length,
    rules_mapped: mapped.length,
  },
  target: { standard: 'AVE', version: AVE_RELEASE, url: 'https://aveproject.org', record_count: AVE_RECORD_COUNT },
  generated: new Date().toISOString().slice(0, 10),
  note:
    'mala scans what is installed on a developer machine (hooks, MCP server configs, skills, slash commands, sub-agents, agent plugins, permission settings) plus agent transcripts and logs. It is static and local: it never connects to MCP servers or observes runtime. Mappings are class-level behavioral equivalence, not asserted identity. Each finding carries its AVE ids in JSON (`refs.ave`) and SARIF (rule `relationships` to the AVE taxonomy).',
  mappings: [...byAve.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([ave_id, ids]) => ({ ave_id, title: AVE.names[ave_id] ?? '', mala_rules: ids })),
  unmapped_rules: unmapped.map((r) => ({
    mala_rule: r.id,
    title: r.title,
    note: [r.refs?.owaspAsi?.join(', '), r.refs?.owaspMcp?.join(', '), r.refs?.cwe?.join(', ')].filter(Boolean).join(' · ') || undefined,
  })),
  coverage: { mala_rules_total: rules.length, mala_rules_mapped: mapped.length, ave_classes_covered: byAve.size },
};

writeFileSync(new URL('../crosswalks/mala-to-ave.json', import.meta.url), `${JSON.stringify(doc, null, 2)}\n`);
console.log(`crosswalks/mala-to-ave.json: ${mapped.length}/${rules.length} rules → ${byAve.size} AVE classes`);
