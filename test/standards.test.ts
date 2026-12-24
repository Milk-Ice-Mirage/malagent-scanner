import { describe, expect, it } from 'vitest';
import { corePlugin } from '../src/core.js';
import { runScan } from '../src/engine.js';
import { demoPlugin } from '../src/demo.js';
import { renderSarif, parseLocation } from '../src/report/sarif.js';
import { AVE, CWE, OWASP_ASI, OWASP_MCP } from '../src/standards.js';

describe('taxonomy refs', () => {
  it('every built-in rule maps to OWASP Agentic and OWASP MCP Top 10', () => {
    for (const r of corePlugin.rules ?? []) {
      expect(r.refs?.owaspAsi?.length, r.id).toBeGreaterThan(0);
      expect(r.refs?.owaspMcp?.length, r.id).toBeGreaterThan(0);
    }
  });

  it('only references known ids', () => {
    for (const r of corePlugin.rules ?? []) {
      for (const id of r.refs?.ave ?? []) expect(AVE.names, `${r.id} → ${id}`).toHaveProperty([id]);
      for (const id of r.refs?.owaspAsi ?? []) expect(OWASP_ASI.names, `${r.id} → ${id}`).toHaveProperty([id]);
      for (const id of r.refs?.owaspMcp ?? []) expect(OWASP_MCP.names, `${r.id} → ${id}`).toHaveProperty([id]);
      for (const id of r.refs?.cwe ?? []) expect(CWE.names, `${r.id} → ${id}`).toHaveProperty([id]);
    }
  });

  it('copies refs onto findings', async () => {
    const result = await runScan({ home: '/x', cwd: '/x' }, [corePlugin, demoPlugin], { agents: ['demo'] });
    expect(result.findings.find((f) => f.rule === 'MALAX-C001')!.refs.ave).toContain('AVE-2026-00004');
  });
});

describe('SARIF', () => {
  it('parses locations without leaking the home path', () => {
    expect(parseLocation('~/.claude/settings.json → hooks.Stop[0]')).toEqual({ uri: '.claude/settings.json', uriBaseId: 'HOME', line: undefined, detail: 'hooks.Stop[0]' });
    expect(parseLocation('~/.claude/skills/x/SKILL.md:12')).toMatchObject({ uri: '.claude/skills/x/SKILL.md', line: 12 });
    expect(parseLocation('/etc/claude-code/managed-settings.json')).toMatchObject({ uri: 'file:///etc/claude-code/managed-settings.json' });
  });

  it('emits rules with taxonomy relationships and results', async () => {
    const plugins = [corePlugin, demoPlugin];
    const result = await runScan({ home: '/x', cwd: '/x' }, plugins, { agents: ['demo'] });
    const sarif = renderSarif(result, result.findings, plugins, '0.0.0') as any;
    const run = sarif.runs[0];
    expect(sarif.version).toBe('2.1.0');
    expect(run.results).toHaveLength(result.findings.length);
    const names = run.taxonomies.map((t: any) => t.name);
    expect(names).toEqual(expect.arrayContaining(['AVE', 'OWASP Top 10 for Agentic Applications', 'OWASP MCP Top 10', 'CWE']));
    const c001 = run.tool.driver.rules.find((r: any) => r.id === 'MALAX-C001');
    expect(c001.properties['security-severity']).toBe('8.0');
    expect(c001.relationships.map((x: any) => x.target.id)).toContain('AVE-2026-00004');
    const ave = run.taxonomies.find((t: any) => t.name === 'AVE');
    expect(ave.taxa.find((t: any) => t.id === 'AVE-2026-00004').helpUri).toContain('aveproject.org');
    expect(JSON.stringify(sarif)).not.toMatch(/DEMODEMODEMO/);
  });
});
