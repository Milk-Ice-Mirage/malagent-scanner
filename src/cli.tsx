#!/usr/bin/env node
import React from 'react';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { Command, Option } from 'commander';
import { render } from 'ink';
import { CATEGORIES, SEVERITY_ORDER, type Category, type Finding, type MalaPlugin, type Severity } from './types.js';
import { runScan, Registry, type ScanEvent, type ScanResult } from './engine.js';
import { builtinPlugins } from './plugins/builtin/index.js';
import { createCvePlugin, cacheFile } from './plugins/builtin/cve.js';
import { CURATED_PACKAGES, fetchAdvisories, type PackageRef } from './plugins/builtin/osv.js';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { demoPlugin } from './demo.js';
import { loadConfig, loadPlugin } from './plugins/loader.js';
import { renderText, renderFinding, c } from './report/text.js';
import { renderSarif } from './report/sarif.js';
import { refsLine } from './report/labels.js';
import { detectLocale, setLocale, tr, LOCALES } from './i18n/index.js';
import { App } from './ui/App.js';
import pkg from '../package.json' with { type: 'json' };

interface Opts {
  json?: boolean;
  sarif?: boolean;
  lang?: string;
  severity: Severity;
  failOn?: Severity;
  path: string;
  plugin?: string[];
  config: boolean;
  disable?: string[];
  disablePlugin?: string[];
  agent?: string[];
  interactive: boolean;
  demo?: boolean;
  verbose?: boolean;
}

const SEVERITIES = ['low', 'medium', 'high'];

async function loadPlugins(opts: Opts, home: string, cwd: string): Promise<{ plugins: MalaPlugin[]; disable: string[] }> {
  const disable = [...(opts.disable ?? [])];
  const disabledPlugins = [...(opts.disablePlugin ?? [])];
  const specs: Array<{ spec: string; base: string }> = [];
  if (opts.config) {
    const { config, bases } = await loadConfig(home, cwd);
    for (const s of config.plugins ?? []) specs.push({ spec: s, base: bases.get(s) ?? cwd });
    disable.push(...(config.disable ?? []));
    disabledPlugins.push(...(config.disablePlugins ?? []));
  }
  const plugins: MalaPlugin[] = builtinPlugins(home, disabledPlugins);
  for (const s of opts.plugin ?? []) specs.push({ spec: s, base: process.cwd() });
  for (const { spec, base } of specs) plugins.push(await loadPlugin(spec, base, home));
  if (opts.demo) plugins.push(demoPlugin);
  return { plugins, disable };
}

function bySeverity(min: Severity) {
  return (fs: Finding[]) => fs.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[min]);
}

function exitCode(findings: Finding[], failOn?: Severity): number {
  if (!failOn) return 0;
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]) ? 1 : 0;
}

async function run(categories: Category[], opts: Opts): Promise<void> {
  const home = homedir();
  const cwd = resolve(opts.path);
  const ctx = { home, cwd };
  const { plugins, disable } = await loadPlugins(opts, home, cwd);
  const scanOpts = { categories, disable, agents: opts.demo ? ['demo'] : opts.agent };
  const filter = bySeverity(opts.severity);

  if (opts.json || opts.sarif) {
    const result = await runScan(ctx, plugins, scanOpts);
    const findings = filter(result.findings);
    const doc = opts.sarif ? renderSarif(result, findings, plugins, pkg.version) : { version: pkg.version, ...result, findings };
    process.stdout.write(`${JSON.stringify(doc, null, 2)}\n`);
    process.exitCode = exitCode(findings, opts.failOn);
    return;
  }

  if (!process.stdout.isTTY) {
    const result = await runScan(ctx, plugins, scanOpts);
    const findings = filter(result.findings);
    process.stdout.write(renderText(result, findings, opts.verbose));
    process.exitCode = exitCode(findings, opts.failOn);
    return;
  }

  const interactive = opts.interactive && !!process.stdin.isTTY;
  let final: ScanResult | undefined;
  await new Promise<void>((done) => {
    const app = render(
      <App
        categories={categories}
        scan={(onEvent: (e: ScanEvent) => void) => runScan(ctx, plugins, scanOpts, onEvent)}
        filter={filter}
        interactive={interactive}
        onDone={(result: ScanResult | undefined, error?: Error) => {
          final = result;
          if (error) process.exitCode = 2;
          else if (result) process.exitCode = exitCode(filter(result.findings), opts.failOn);
        }}
      />,
      { exitOnCtrlC: false },
    );
    app.waitUntilExit().then(() => done(), () => done());
  });
  // Non-interactive: the live frame shows progress and score; the full list goes to scrollback as text.
  if (!interactive && final) {
    const findings = filter(final.findings);
    if (findings.length > 0) process.stdout.write(`${findings.map((f) => renderFinding(f, opts.verbose)).join('\n\n')}\n\n`);
  }
}

async function listRules(opts: Opts): Promise<void> {
  const { plugins, disable } = await loadPlugins(opts, homedir(), resolve(opts.path));
  const off = new Set(disable);
  new Registry(plugins); // validates unique ids and registers plugin translations
  if (opts.json) {
    const rules = plugins.flatMap((p) =>
      (p.rules ?? []).map((r) => ({ id: r.id, kind: r.kind, severity: r.severity, title: tr(`${r.id}.title`, r.title), plugin: p.name, enabled: !off.has(r.id), refs: r.refs ?? {} })),
    );
    process.stdout.write(`${JSON.stringify(rules, null, 2)}\n`);
    return;
  }
  for (const p of plugins) {
    if (!p.rules?.length) continue;
    process.stdout.write(`\n${c.bold(p.name)}${p.version ? c.gray(` v${p.version}`) : ''}\n`);
    for (const r of p.rules) {
      const sev = r.severity === 'high' ? c.red : r.severity === 'medium' ? c.yellow : c.cyan;
      const line = `  ${r.id.padEnd(12)} ${sev(r.severity.padEnd(7))}${c.gray(r.kind.padEnd(12))} ${tr(`${r.id}.title`, r.title)}`;
      process.stdout.write(`${off.has(r.id) ? c.gray(`${line} ${tr('cli.rules.disabled', '(disabled)')}`) : line}\n`);
      const refs = refsLine(r.refs);
      if (refs) process.stdout.write(`${' '.repeat(35)}${c.gray(refs)}\n`);
    }
  }
  process.stdout.write('\n');
}

/** Pick the locale before building help text: --lang is read straight from argv. */
function argvLang(argv: string[]): string | undefined {
  const i = argv.findIndex((a) => a === '--lang' || a.startsWith('--lang='));
  if (i === -1) return undefined;
  return argv[i]!.includes('=') ? argv[i]!.split('=')[1] : argv[i + 1];
}
setLocale(detectLocale(argvLang(process.argv)));

function withScanOptions(cmd: Command): Command {
  return cmd
    .option('--json', tr('cli.opt.json', 'machine-readable JSON output'))
    .option('--sarif', tr('cli.opt.sarif', 'SARIF 2.1.0 output (GitHub code scanning)'))
    .addOption(new Option('--severity <level>', tr('cli.opt.severity', 'minimum severity to report')).choices(SEVERITIES).default('low'))
    .addOption(new Option('--fail-on <level>', tr('cli.opt.failOn', 'exit 1 when a finding at or above this severity exists (CI)')).choices(SEVERITIES))
    .option('--path <dir>', tr('cli.opt.path', 'project directory for project-level configs'), process.cwd())
    .option('--plugin <spec...>', tr('cli.opt.plugin', 'load a plugin: npm package, .js/.mjs module or .json rule pack'))
    .option('--no-config', tr('cli.opt.noConfig', 'ignore ~/.config/mala/config.json and .malarc.json'))
    .option('--disable <rule...>', tr('cli.opt.disable', 'turn off rules by id'))
    .option('--disable-plugin <name...>', tr('cli.opt.disablePlugin', 'turn off built-in plugins: mala:ave, mala:cve'))
    .option('--agent <id...>', tr('cli.opt.agent', 'only scan these agents (e.g. claude-code)'))
    .option('--no-interactive', tr('cli.opt.noInteractive', 'print results and exit without the interactive list'))
    .option('--demo', tr('cli.opt.demo', 'scan a built-in fake agent with deliberately bad config'))
    .option('-v, --verbose', tr('cli.opt.verbose', 'include why/fix in plain-text output'))
    .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES));
}

const program = new Command()
  .name('mala')
  .description(tr('cli.description', '🌶️  A security checkup for your AI coding agents.'))
  .version(pkg.version, '-V, --version');

const commands: Array<[string, string, Category[]]> = [
  ['scan', tr('cli.cmd.scan', 'full checkup with a health score (default)'), CATEGORIES],
  ['hooks', tr('cli.cmd.hooks', 'analyze hook commands'), ['hooks']],
  ['mcp', tr('cli.cmd.mcp', 'audit MCP server configs'), ['mcp']],
  ['plugins', tr('cli.cmd.plugins', 'audit agent plugins, skills, slash commands and sub-agents'), ['plugins']],
  ['perms', tr('cli.cmd.perms', 'check permission settings'), ['perms']],
  ['vulns', tr('cli.cmd.vulns', 'check agent, MCP and plugin packages for known CVEs'), ['vulns']],
  ['traces', tr('cli.cmd.traces', 'scan transcripts, logs and caches for secrets'), ['traces']],
];

for (const [name, desc, cats] of commands) {
  withScanOptions(program.command(name, { isDefault: name === 'scan' }).description(desc)).action((opts: Opts) => run(cats, opts));
}

withScanOptions(program.command('rules').description(tr('cli.cmd.rules', 'list the rules from built-in and loaded plugins'))).action((opts: Opts) => listRules(opts));

program
  .command('update-db')
  .description(tr('cli.cmd.updateDb', 'download the latest advisories for the CVE check (uses the network)'))
  .option('--with-installed', tr('cli.opt.withInstalled', 'also query the packages found on this machine (sends their names to osv.dev)'))
  .option('--path <dir>', tr('cli.opt.path', 'project directory for project-level configs'), process.cwd())
  .action(async (opts: { withInstalled?: boolean; path: string }) => {
    const home = homedir();
    const packages: PackageRef[] = [...CURATED_PACKAGES];
    if (opts.withInstalled) {
      const { claudeCode } = await import('./agents/claude-code.js');
      const targets = await claudeCode.collect({ home, cwd: resolve(opts.path) });
      for (const t of targets) {
        if (t.kind === 'package' && !packages.some((p) => p.ecosystem === t.ecosystem && p.name === t.name)) packages.push({ ecosystem: t.ecosystem, name: t.name });
      }
    }
    process.stdout.write(`${tr('cli.updateDb.querying', 'Querying osv.dev and the MCP vulnerability-db for {count} packages…', { count: packages.length })}\n`);
    const db = await fetchAdvisories(packages, (m) => process.stdout.write(`  ${c.gray(m)}\n`));
    const file = cacheFile(home);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify(db));
    const total = createCvePlugin(home).db.advisories;
    process.stdout.write(`${c.green('✔')} ${tr('cli.updateDb.done', 'Saved {count} advisories to {file} ({total} with the bundled snapshot).', { count: db.advisories.length, file: file.replace(home, '~'), total })}\n`);
  });

program
  .command('fix')
  .description(tr('cli.cmd.fix', 'guided remediation (coming in v0.4)'))
  .action(() => {
    process.stdout.write(tr('cli.fix.unavailable', 'mala fix is not available yet. Run `mala scan` and follow the "Fix" hint on each finding.\n'));
  });

program.parseAsync().catch((e: Error) => {
  process.stderr.write(`${c.red(tr('cli.error', 'error'))} ${e.message}\n`);
  process.exitCode = 2;
});
