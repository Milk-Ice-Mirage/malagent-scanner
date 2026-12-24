import React from 'react';
import { describe, expect, it } from 'vitest';
import { render } from 'ink-testing-library';
import { App } from '../src/ui/App.js';
import { runScan } from '../src/engine.js';
import { corePlugin } from '../src/core.js';
import { demoPlugin } from '../src/demo.js';
import { CATEGORIES } from '../src/types.js';
import type { ScanResult } from '../src/engine.js';

const result: ScanResult = {
  findings: [],
  score: 100,
  agents: [{ id: 'claude-code', name: 'Claude Code' }, { id: 'git-ai', name: 'Git AI', kind: 'tool' }],
  plugins: [],
  stats: { targets: 1, traceFiles: 0, traceLines: 0, traceCached: 0, rules: 1 },
  hooks: { agents: [{ id: 'claude-code', name: 'Claude Code', total: 81, owners: { user: 43, managed: 28, plugin: 8, tool: 2 } }], blackBoxes: 5 },
  errors: [],
  durationMs: 1,
};

describe('TUI', () => {
  it('shows stages, score and findings for the demo agent', async () => {
    let finished = false;
    const { frames } = render(
      <App
        categories={CATEGORIES}
        scan={(onEvent) => runScan({ home: '/nonexistent', cwd: '/nonexistent' }, [corePlugin, demoPlugin], { agents: ['demo'] }, onEvent)}
        filter={(f) => f}
        interactive={false}
        onDone={() => { finished = true; }}
      />,
    );
    for (let i = 0; i < 50 && !finished; i++) await new Promise((r) => setTimeout(r, 20));
    const frame = [...frames].reverse().find((f) => f.includes('Fix this first')) ?? '';
    expect(finished).toBe(true);
    expect(frame).toContain('Demo Agent');
    expect(frame).toMatch(/at risk|needs attention|good/); // the gauge's grade
    expect(frame).toContain('Agent traces'); // a category card
    expect(frame).toMatch(/\d+ open findings/);
    // while scanning, Malax shows up with what it is looking at
    expect(frames.join('\n')).toMatch(/Malax is .*…/);
    expect(frame).not.toContain('DEMODEMODEMO');
  });

  it('lets you move through findings and shows details', async () => {
    const { lastFrame, stdin } = render(
      <App
        categories={CATEGORIES}
        scan={(onEvent) => runScan({ home: '/nonexistent', cwd: '/nonexistent' }, [corePlugin, demoPlugin], { agents: ['demo'] }, onEvent)}
        filter={(f) => f}
        interactive={true}
        onDone={() => {}}
      />,
    );
    const wait = () => new Promise((r) => setTimeout(r, 30));
    for (let i = 0; i < 50 && !(lastFrame() ?? '').includes('q quit'); i++) await wait();
    expect(lastFrame()).toContain('❯ HIGH');
    expect(lastFrame()).toContain('Download the script once'); // details of the first finding
    await wait();
    stdin.write('j');
    for (let i = 0; i < 20 && !(lastFrame() ?? '').includes('Double-check'); i++) await wait();
    expect(lastFrame()).toContain('Double-check the package name'); // details of the second finding
  });
  it('shows add-ons and the hook summary with the result', async () => {
    const { frames } = render(<App categories={['hooks']} scan={async (on) => (on({ type: 'agents', agents: result.agents }), result)} filter={(f) => f} interactive={false} onDone={() => {}} />);
    await new Promise((r) => setTimeout(r, 50));
    const frame = frames.join('\n');
    expect(frame).toContain('Add-ons: Git AI');
    const row = frame.split('\n').find((l) => l.startsWith('Claude Code'))!;
    expect(row.replace(/\s+/g, ' ')).toMatch(/^Claude Code 81 █+ 43 28 8 2$/);
    expect(frame).toMatch(/■ you.*■ org.*■ plugins.*■ add-ons/);
    expect(frame).toContain('5 compiled programs');
  });
});


describe('mascot', async () => {
  const { mascotText, mascotCells, MASCOT_STATES, MASCOT_W, MASCOT_H } = await import('../src/ui/Mascot.js');
  it('draws every mood inside its 28 × 16 box', () => {
    for (const s of MASCOT_STATES)
      for (let t = 0; t < 24; t++) {
        const g = mascotCells(s, t);
        expect(g).toHaveLength(MASCOT_H);
        expect(g.every((r) => r.length === MASCOT_W)).toBe(true);
      }
    expect(mascotText('angry', 0)).toContain('@   @');
    expect(mascotText('scan', 0)).toContain('[ o   o ]');
    expect(mascotText('rest', 14)).toContain('-   -');
  });
});

describe('mouse', () => {
  it('parses SGR mouse reports', async () => {
    const { parseMouse } = await import('../src/ui/mouse.js');
    expect(parseMouse('\x1b[<0;5;3M\x1b[<0;5;3m\x1b[<35;10;2M\x1b[<64;1;1M\x1b[<65;1;1M')).toEqual([
      { type: 'down', x: 4, y: 2, button: 0 },
      { type: 'up', x: 4, y: 2, button: 0 },
      { type: 'move', x: 9, y: 1, button: 3 },
      { type: 'wheel-up', x: 0, y: 0, button: 0 },
      { type: 'wheel-down', x: 0, y: 0, button: 0 },
    ]);
  });

  it('joins reports split across reads', async () => {
    const { mouseParser } = await import('../src/ui/mouse.js');
    const parse = mouseParser();
    expect(parse('\x1b[<35;10;2M\x1b')).toHaveLength(1);
    expect(parse('[<0;8')).toEqual([]);
    expect(parse('0;7M')).toEqual([{ type: 'down', x: 79, y: 6, button: 0 }]);
  });

  it('opens a finding on click and filters by a category card', async () => {
    const { frames, stdin } = render(
      <App
        categories={CATEGORIES}
        scan={(onEvent) => runScan({ home: '/nonexistent', cwd: '/nonexistent' }, [corePlugin, demoPlugin], { agents: ['demo'] }, onEvent)}
        filter={(f) => f}
        interactive={true}
        mouse={true}
        onDone={() => {}}
      />,
    );
    const wait = () => new Promise((r) => setTimeout(r, 20));
    // the mouse-mode switch is written to stdout too; skip it when reading the screen
    const lastFrame = () => frames.filter((f) => !f.startsWith('\x1b[?')).at(-1);
    for (let i = 0; i < 50 && !(lastFrame() ?? '').includes('❯'); i++) await wait();
    await wait();
    const at = (needle: string) => {
      const lines = (lastFrame() ?? '').split('\n');
      const y = lines.findIndex((l) => l.includes(needle));
      return { x: lines[y]!.indexOf(needle) + 1, y: y + 1 }; // 1-based, as terminals send
    };
    // click the second row of the list
    const listRows = () => (lastFrame() ?? '').split('\n').filter((l) => /^ {2}(HIGH|MEDIUM|LOW) /.test(l));
    for (let i = 0; i < 50 && listRows().length === 0; i++) await wait();
    const rows = listRows();
    if (!rows.length) throw new Error(lastFrame());
    const second = rows[0]!.trim().split(/\s{2,}/).at(-1)!;
    const p = at(second);
    stdin.write(`\x1b[<0;${p.x};${p.y}M`);
    for (let i = 0; i < 20 && !(lastFrame() ?? '').split('\n').some((l) => l.startsWith('❯') && l.includes(second)); i++) await wait();
    expect((lastFrame() ?? '').split('\n').some((l) => l.startsWith('❯') && l.includes(second))).toBe(true);
    // click the "Known vulnerabilities" card: only vulns remain
    const card = at('Agent traces');
    stdin.write(`\x1b[<0;${card.x};${card.y}M`);
    for (let i = 0; i < 20 && !(lastFrame() ?? '').includes('showing only these'); i++) await wait();
    expect(lastFrame()).toContain('showing only these');
    const listed = (lastFrame() ?? '').split('\n').filter((l) => /^(❯| ) (HIGH|MEDIUM|LOW) /.test(l));
    expect(listed.length).toBeGreaterThan(0);
    expect(listed.every((l) => l.includes('traces'))).toBe(true);
  });
});
