/**
 * Refresh the data bundled with the built-in plugins:
 *   src/data/ave-catalog.json   ← AVE records (aveproject/ave, Apache-2.0)
 *   src/data/osv-snapshot.json  ← OSV advisories for CURATED_PACKAGES
 *
 *   npm run build-data
 */
import { writeFileSync } from 'node:fs';
import { CURATED_PACKAGES, fetchAdvisories } from '../src/plugins/builtin/osv.js';

const AVE_URL = 'https://raw.githubusercontent.com/aveproject/ave/main/dist/ave-records-latest.json';

interface RawAve {
  ave_id: string;
  title: string;
  severity: string;
  status: string;
  component_type?: string;
  attack_class?: string;
  detection_stage?: string;
  owasp_asi?: string[] | null;
  owasp_mcp?: string[] | null;
  mitre_atlas?: string[] | null;
  description?: string;
  published?: string;
  last_updated?: string;
}

const out = (file: string, data: unknown) => writeFileSync(new URL(`../src/data/${file}`, import.meta.url), `${JSON.stringify(data, null, 1)}\n`);

const res = await fetch(AVE_URL);
if (!res.ok) throw new Error(`AVE: ${res.status}`);
const raw = (await res.json()) as RawAve[];
const records = raw
  .filter((r) => r.status === 'active')
  .map((r) => ({
    id: r.ave_id,
    title: r.title,
    severity: r.severity,
    componentType: r.component_type,
    attackClass: r.attack_class,
    detectionStage: r.detection_stage,
    owaspAsi: r.owasp_asi ?? [],
    owaspMcp: r.owasp_mcp ?? [],
    atlas: r.mitre_atlas ?? [],
    summary: (r.description ?? '').split(/(?<=\.)\s/)[0]!.slice(0, 300),
  }))
  .sort((a, b) => a.id.localeCompare(b.id));
out('ave-catalog.json', {
  meta: { source: 'https://github.com/aveproject/ave', license: 'Apache-2.0', fetched: new Date().toISOString(), records: records.length },
  records,
});
console.log(`ave-catalog.json: ${records.length} active records`);

const db = await fetchAdvisories(CURATED_PACKAGES, (m) => console.log(m));
out('osv-snapshot.json', db);
console.log(`osv-snapshot.json: ${db.advisories.length} advisories`);
