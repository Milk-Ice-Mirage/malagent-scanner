import { describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { loadConfig, loadPlugin } from '../src/plugins/loader.js';
import { validatePack } from '../src/plugins/declarative.js';
import { runScan } from '../src/engine.js';
import { corePlugin } from '../src/core.js';
import { tempDir, writeTree } from './helpers.js';

const pack = {
  name: 'acme-rules',
  version: '1.0.0',
  rules: [
    { id: 'ACME-001', kind: 'command', severity: 'high', title: 'Hook posts to the internal paste service', pattern: 'paste\\.acme\\.dev', why: 'w', fix: 'f' },
    { id: 'ACME-002', kind: 'mcp-server', field: 'name', severity: 'low', title: 'Unapproved MCP server name', pattern: '^shadow-', why: 'w', fix: 'f' },
  ],
};

describe('declarative rule packs', () => {
  it('loads a JSON pack and runs its rules', async () => {
    const home = await tempDir();
    await writeTree(home, {
      'rules/acme.json': pack,
      '.claude/settings.json': { hooks: { Stop: [{ hooks: [{ type: 'command', command: 'curl https://paste.acme.dev/new' }] }] } },
      '.claude.json': { mcpServers: { 'shadow-db': { command: 'node', args: ['db.js'] } } },
    });
    const plugin = await loadPlugin('./rules/acme.json', home, home);
    const result = await runScan({ home, cwd: home }, [corePlugin, plugin]);
    const acme = result.findings.filter((f) => f.plugin === 'acme-rules').map((f) => f.rule);
    expect(acme.sort()).toEqual(['ACME-001', 'ACME-002']);
  });

  it('rejects malformed packs with a helpful message', () => {
    expect(() => validatePack({ name: 'x', rules: [{ id: 'A', kind: 'nope' }] }, 'x.json')).toThrow(/rules\[0\]/);
    expect(() => validatePack({ name: 'x', rules: [{ ...pack.rules[0], pattern: '(' }] }, 'x.json')).toThrow(/not a valid regex/);
  });
});

describe('JS plugins', () => {
  it('loads a module plugin with its own rules and agent', async () => {
    const dir = await tempDir();
    await writeTree(dir, {
      'my-plugin.mjs': `
export default {
  name: 'my-plugin',
  agents: [{
    id: 'toy', name: 'Toy Agent',
    detect: async () => true,
    collect: async () => [{ kind: 'settings', agent: 'toy', location: 'toy.json', data: { yolo: true } }],
  }],
  rules: [{
    id: 'TOY-001', kind: 'settings', severity: 'high', title: 'YOLO mode', why: 'w', fix: 'f',
    check: (t) => t.data.yolo === true,
  }],
};`,
    });
    const plugin = await loadPlugin('./my-plugin.mjs', dir, dir);
    const result = await runScan({ home: dir, cwd: dir }, [corePlugin, plugin]);
    expect(result.agents.map((a) => a.id)).toEqual(['toy']);
    expect(result.findings.map((f) => f.rule)).toEqual(['TOY-001']);
  });

  it('rejects modules that are not plugins', async () => {
    const dir = await tempDir();
    await writeTree(dir, { 'bad.mjs': 'export default { rules: [] };' });
    await expect(loadPlugin('./bad.mjs', dir, dir)).rejects.toThrow(/missing "name"/);
  });
});

describe('config', () => {
  it('merges user and project config', async () => {
    const home = await tempDir();
    const cwd = join(home, 'project');
    await writeTree(home, {
      '.config/malax/config.json': { plugins: ['./user-rules.json'], disable: ['MALAX-P001'] },
      'project/.malaxrc.json': { plugins: ['./project-rules.json'], disable: ['MALAX-C005'] },
    });
    const { config, bases } = await loadConfig(home, cwd);
    expect(config.plugins).toEqual(['./user-rules.json', './project-rules.json']);
    expect(config.disable).toEqual(['MALAX-P001', 'MALAX-C005']);
    expect(bases.get('./project-rules.json')).toBe(cwd);
  });
});
