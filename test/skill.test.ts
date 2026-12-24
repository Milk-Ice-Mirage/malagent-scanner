import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runScan } from '../src/engine.js';
import { builtinPlugins } from '../src/plugins/builtin/index.js';
import { tempDir, writeTree } from './helpers.js';

const SKILL = readFileSync(join(import.meta.dirname, '../skills/malax/SKILL.md'), 'utf8');

describe('the malax skill for agents', () => {
  it('has the frontmatter agents need to load it', () => {
    const front = /^---\n([\s\S]*?)\n---\n/.exec(SKILL)?.[1] ?? '';
    expect(front).toMatch(/^name: malax$/m);
    expect(front).toMatch(/^description: .{100,}$/m);
  });

  it('passes malax’s own skill and instruction rules', async () => {
    const home = await tempDir();
    await writeTree(home, { '.claude/skills/malax/SKILL.md': SKILL, '.codex/skills/malax/SKILL.md': SKILL });
    const result = await runScan({ home, cwd: home }, builtinPlugins(home), { categories: ['plugins'] });
    expect(result.stats.targets).toBeGreaterThan(0); // the skill was read
    expect(result.findings.map((f) => `${f.rule} ${f.title}`)).toEqual([]);
  });

  it('gives advice for every rule family', () => {
    for (const family of ['MALAX-C0xx', 'MALAX-M0xx', 'MALAX-S0xx', 'MALAX-I0xx', 'MALAX-P001', 'MALAX-V001', 'MALAX-T001', 'MALAX-X0xx', 'AVE-2026-']) expect(SKILL).toContain(family);
  });
});
