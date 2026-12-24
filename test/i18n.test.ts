import { afterEach, describe, expect, it } from 'vitest';
import { detectLocale, normalizeLocale, setLocale, tr } from '../src/i18n/index.js';
import { zhCN } from '../src/i18n/zh-CN.js';
import { corePlugin } from '../src/core.js';
import { runScan } from '../src/engine.js';
import { demoPlugin } from '../src/demo.js';
import { compilePack } from '../src/plugins/declarative.js';

afterEach(() => setLocale('en'));

describe('locale detection', () => {
  it('normalizes common spellings', () => {
    expect(normalizeLocale('zh_CN.UTF-8')).toBe('zh-CN');
    expect(normalizeLocale('zh-Hans')).toBe('zh-CN');
    expect(normalizeLocale('en_US.UTF-8')).toBe('en');
    expect(normalizeLocale('C')).toBeUndefined();
    expect(normalizeLocale('fr_FR')).toBeUndefined();
  });

  it('prefers --lang, then MALAX_LANG, then LC_ALL / LANG', () => {
    expect(detectLocale('zh-CN', { LANG: 'en_US.UTF-8' })).toBe('zh-CN');
    expect(detectLocale(undefined, { MALAX_LANG: 'zh', LC_ALL: 'en_US.UTF-8' })).toBe('zh-CN');
    expect(detectLocale(undefined, { LC_ALL: 'zh_CN.UTF-8', LANG: 'en_US.UTF-8' })).toBe('zh-CN');
    expect(detectLocale(undefined, { LC_ALL: 'C', LANG: 'zh_CN.UTF-8' })).toBe('zh-CN');
  });
});

describe('translations', () => {
  it('falls back to English and interpolates', () => {
    expect(tr('nope', 'Hello {name}', { name: 'malax' })).toBe('Hello malax');
    setLocale('zh-CN');
    expect(tr('ui.score', 'Score')).toBe('得分');
  });

  it('covers every built-in rule in Chinese', () => {
    const missing = (corePlugin.rules ?? []).flatMap((r) => ['title', 'why', 'fix'].map((f) => `${r.id}.${f}`)).filter((k) => !(k in zhCN));
    expect(missing).toEqual([]);
  });

  it('keeps placeholders intact in Chinese templates', () => {
    for (const [key, value] of Object.entries(zhCN)) {
      for (const p of value.match(/\{([a-z]\w*)\}/g) ?? []) {
        expect(['{count}', '{secret}', '{server}', '{pkg}', '{known}', '{field}', '{entry}', '{what}', '{type}', '{name}', '{source}', '{findings}', '{rules}', '{targets}', '{files}', '{secs}', '{list}', '{version}', '{id}', '{fixed}', '{host}', '{key}', '{title}', '{file}', '{total}', '{reason}', '{date}', '{first}', '{last}', '{dir}', '{error}', '{tool}', '{agents}', '{hosts}', '{commands}', '{size}', '{host}', '{what}', '{path}', '{signer}', '{does}', '{who}', '{agent}', '{owner}', '{table}', '{rows}', '{parts}'], key).toContain(p);
      }
    }
  });

  it('localizes findings, including dynamic titles', async () => {
    setLocale('zh-CN');
    const result = await runScan({ home: '/nonexistent', cwd: '/nonexistent' }, [corePlugin, demoPlugin], { agents: ['demo'] });
    const c001 = result.findings.find((f) => f.rule === 'MALAX-C001')!;
    expect(c001.title).toBe('把远程脚本直接管道给 shell 执行');
    expect(c001.fix).toContain('下载');
    const m001 = result.findings.find((f) => f.rule === 'MALAX-M001')!;
    expect(m001.title).toMatch(/^MCP 服务「fs」运行未锁定版本的包/);
    const t001 = result.findings.find((f) => f.rule === 'MALAX-T001')!;
    expect(t001.title).toBe('Agent 痕迹中发现 Anthropic API 密钥');
  });

  it('lets JSON rule packs ship translations', async () => {
    const plugin = compilePack({
      name: 'p',
      rules: [{ id: 'P-1', kind: 'settings', severity: 'low', title: 'Has yolo', why: 'w', fix: 'f', pattern: 'yolo', i18n: { 'zh-CN': { title: '开启了 yolo' } } }],
    });
    const agent = { id: 'a', name: 'A', detect: async () => true, collect: async () => [{ kind: 'settings' as const, agent: 'a', location: 'x', data: { yolo: true } }] };
    setLocale('zh-CN');
    const result = await runScan({ home: '/x', cwd: '/x' }, [corePlugin, { ...plugin, agents: [agent] }], { agents: ['a'] });
    expect(result.findings.find((f) => f.rule === 'P-1')!.title).toBe('开启了 yolo');
    expect(result.findings.find((f) => f.rule === 'P-1')!.why).toBe('w');
  });
});
