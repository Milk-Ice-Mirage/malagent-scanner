import React from 'react';
import { describe, expect, it } from 'vitest';
import { render } from 'ink-testing-library';
import { App } from '../src/ui/App.js';
import { runScan } from '../src/engine.js';
import { corePlugin } from '../src/core.js';
import { demoPlugin } from '../src/demo.js';
import { CATEGORIES } from '../src/types.js';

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
    const frame = [...frames].reverse().find((f) => f.includes('Score')) ?? '';
    expect(finished).toBe(true);
    expect(frame).toContain('Demo Agent');
    expect(frame).toContain('Score');
    expect(frame).toContain('Agent traces');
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
});

