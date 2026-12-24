import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runScan } from '../src/engine.js';
import { builtinPlugins } from '../src/plugins/builtin/index.js';
import { tempDir, writeTree } from './helpers.js';

const SKILL = readFileSync(join(import.meta.dirname, '../skills/mala/SKILL.md'), 'utf8');

describe('the mala skill for agents', () => {
  it('has the frontmatter agents need to load it', () => {
    const front = /^---\n([\s\S]*?)\n---\n/.exec(SKILL)?.[1] ?? '';
    expect(front).toMatch(/^name: mala$/m);
    expect(front).toMatch(/^description: .{100,}$/m);
  });

  it('passes mala’s own skill and instruction rules', async () => {
    const home = await tempDir();
    await writeTree(home, { '.claude/skills/mala/SKILL.md': SKILL, '.codex/skills/mala/SKILL.md': SKILL });
    const result = await runScan({ home, cwd: home }, builtinPlugins(home), { categories: ['plugins'] });
    expect(result.stats.targets).toBeGreaterThan(0); // the skill was read
    expect(result.findings.map((f) => `${f.rule} ${f.title}`)).toEqual([]);
  });

  it('gives advice for every rule family', () => {
    for (const family of ['MALA-C0xx', 'MALA-M0xx', 'MALA-S0xx', 'MALA-I0xx', 'MALA-P001', 'MALA-V001', 'MALA-T001', 'MALA-X0xx', 'AVE-2026-']) expect(SKILL).toContain(family);
  });
});
