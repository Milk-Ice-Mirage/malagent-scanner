#!/usr/bin/env node
import React from 'react';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { Command, Option } from 'commander';
import { render } from 'ink';
import { CATEGORIES, SEVERITY_ORDER, type Category, type Finding, type MalaxPlugin, type Severity } from './types.js';
import { runScan, Registry, type ScanEvent, type ScanOptions, type ScanResult } from './engine.js';
import { score } from './score.js';
import { acceptanceActive, findRisks, loadRisks, loadTraceCache, saveRisks, saveTraceCache, stateDir, updateRisks, type Risk, type RiskRegister, type RiskStatus } from './state.js';
import { builtinPlugins } from './plugins/builtin/index.js';
import { createCvePlugin, cacheFile } from './plugins/builtin/cve.js';
import { CURATED_PACKAGES, fetchAdvisories, type PackageRef } from './plugins/builtin/osv.js';
import { mkdirSync, writeFileSync } from 'node:fs';
import { demoPlugin } from './demo.js';
import { loadConfig, loadPlugin } from './plugins/loader.js';
import { renderText, renderFinding, c } from './report/text.js';
import { renderSarif } from './report/sarif.js';
import { padDisplay, refsLine, reportLine, sevLabel } from './report/labels.js';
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
  state: boolean;
  rescan?: boolean;
  showIgnored?: boolean;
  /** --report <file> / --no-report: true by default, a path when given. */
  report?: boolean | string;
  /** --no-mouse */
  mouse?: boolean;
}

const SEVERITIES = ['low', 'medium', 'high'];

async function loadPlugins(opts: Opts, home: string, cwd: string): Promise<{ plugins: MalaxPlugin[]; disable: string[] }> {
  const disable = [...(opts.disable ?? [])];
  const disabledPlugins = [...(opts.disablePlugin ?? [])];
  const specs: Array<{ spec: string; base: string }> = [];
  if (opts.config) {
    const { config, bases } = await loadConfig(home, cwd);
    for (const s of config.plugins ?? []) specs.push({ spec: s, base: bases.get(s) ?? cwd });
    disable.push(...(config.disable ?? []));
    disabledPlugins.push(...(config.disablePlugins ?? []));
  }
  const plugins: MalaxPlugin[] = builtinPlugins(home, disabledPlugins);
  for (const s of opts.plugin ?? []) specs.push({ spec: s, base: process.cwd() });
  for (const { spec, base } of specs) plugins.push(await loadPlugin(spec, base, home));
  if (opts.demo) plugins.push(demoPlugin);
  return { plugins, disable };
}

function bySeverity(min: Severity, showIgnored = false) {
  return (fs: Finding[]) => fs.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[min] && (showIgnored || f.status !== 'ignored'));
}

/** Accepted and ignored risks never fail a CI run. */
function exitCode(findings: Finding[], failOn?: Severity): number {
  if (!failOn) return 0;
  return findings.some((f) => f.status !== 'accepted' && f.status !== 'ignored' && SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]) ? 1 : 0;
}

/**
 * Run a scan with local state: skip trace files already scanned (by size, mtime and
 * SHA-256), then record the findings in the risk register and label each one.
 * The demo and --no-state scans read and write nothing.
 */
async function scanWithState(ctx: { home: string; cwd: string }, plugins: MalaxPlugin[], scanOpts: ScanOptions, opts: Opts, categories: Category[], onEvent?: (e: ScanEvent) => void): Promise<ScanResult> {
  if (!opts.state || opts.demo) {
    // Nothing goes to the state directory; a report only where one was asked for.
    const result = await runScan(ctx, plugins, scanOpts, onEvent);
    if (typeof opts.report === 'string') result.reportFile = await writeHtmlReport(ctx, plugins, scanOpts, result, resolve(opts.report));
    return result;
  }
  const dir = stateDir(ctx.home);
  const traceCache = loadTraceCache(dir);
  const result = await runScan(ctx, plugins, { ...scanOpts, traceCache, rescan: opts.rescan }, onEvent);
  const reg = loadRisks(dir);
  const { findings, resolved } = updateRisks(reg, result.findings, { agents: result.agents.map((a) => a.id), categories });
  try {
    if (categories.includes('traces')) saveTraceCache(dir, traceCache);
    saveRisks(dir, reg);
  } catch (e) {
    result.errors.push(tr('cli.state.saveFailed', 'Could not save scan state to {dir}: {error}', { dir: dir.replace(ctx.home, '~'), error: (e as Error).message }));
  }
  const out = { ...result, findings, score: score(findings), resolved: resolved.length };
  if (typeof opts.report === 'string' || (opts.report !== false && !opts.json && !opts.sarif)) {
    try {
      out.reportFile = await writeHtmlReport(ctx, plugins, scanOpts, out, typeof opts.report === 'string' ? resolve(opts.report) : join(dir, 'report.html'));
    } catch (e) {
      out.reportError = tr('cli.report.failed', 'Could not write the report: {error}', { error: (e as Error).message });
    }
  }
  return out;
}

/** Build the inventory and write the HTML report; returns the path shown to the user (~ for home). */
async function writeHtmlReport(ctx: { home: string; cwd: string }, plugins: MalaxPlugin[], scanOpts: ScanOptions, result: ScanResult, file: string): Promise<string> {
  const { buildInventory } = await import('./inventory.js');
  const { renderHtmlReport } = await import('./report/html.js');
  const inv = await buildInventory(ctx, plugins, { agents: scanOpts.agents });
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  writeFileSync(file, renderHtmlReport(result, inv, ctx.home), { mode: 0o600 });
  return file.startsWith(`${ctx.home}/`) ? `~${file.slice(ctx.home.length)}` : file;
}

async function run(categories: Category[], opts: Opts): Promise<void> {
  const home = homedir();
  const cwd = resolve(opts.path);
  const ctx = { home, cwd };
  const { plugins, disable } = await loadPlugins(opts, home, cwd);
  const scanOpts = { categories, disable, agents: opts.demo ? ['demo'] : opts.agent };
  const filter = bySeverity(opts.severity, opts.showIgnored);
  const scan = (onEvent?: (e: ScanEvent) => void) => scanWithState(ctx, plugins, scanOpts, opts, categories, onEvent);

  if (opts.json || opts.sarif) {
    const result = await scan();
    const findings = filter(result.findings);
    const doc = opts.sarif ? renderSarif(result, findings, plugins, pkg.version) : { version: pkg.version, ...result, findings };
    process.stdout.write(`${JSON.stringify(doc, null, 2)}\n`);
    process.exitCode = exitCode(findings, opts.failOn);
    return;
  }

  if (!process.stdout.isTTY) {
    const result = await scan();
    const findings = filter(result.findings);
    process.stdout.write(renderText(result, findings, opts.verbose));
    process.exitCode = exitCode(findings, opts.failOn);
    return;
  }

  const interactive = opts.interactive && !!process.stdin.isTTY;
  // Mouse needs the alternate screen: there the frame starts at the top, so a click's row is a layout row.
  const mouse = interactive && opts.mouse !== false && !process.env.MALAX_NO_MOUSE;
  let final: ScanResult | undefined;
  // Mouse rows are layout rows, so the frame must start at the top-left cell. Ink's own
  // alternate-screen mode keeps the cursor where the shell left it, so enter it here, home the
  // cursor, and leave it again on any exit.
  const leave = () => process.stdout.write('\x1b[?1049l');
  if (mouse) {
    process.stdout.write('\x1b[?1049h\x1b[H\x1b[2J');
    process.once('exit', leave);
  }
  await new Promise<void>((done) => {
    const app = render(
      <App
        categories={categories}
        scan={scan}
        filter={filter}
        interactive={interactive}
        onOpenReport={openReport}
        mouse={mouse}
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
  // Back on the main screen: leave the result in the scrollback as text.
  if (mouse) {
    process.off('exit', leave);
    leave();
    if (final) process.stdout.write(renderText(final, filter(final.findings), opts.verbose));
  }
  // Non-interactive: the live frame shows progress and score; the full list goes to scrollback as text.
  if (!interactive && final) {
    const findings = filter(final.findings);
    if (findings.length > 0) process.stdout.write(`${findings.map((f) => renderFinding(f, opts.verbose)).join('\n\n')}\n\n`);
  }
}

/** Open a file with the system's default app (the browser, for the report). */
function openReport(file: string): void {
  const path = file.startsWith('~/') ? join(homedir(), file.slice(2)) : file;
  const [cmd, args] = process.platform === 'darwin' ? ['open', [path]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', path]] : ['xdg-open', [path]];
  spawn(cmd as string, args as string[], { stdio: 'ignore', detached: true }).on('error', () => {}).unref();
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
    .option('--no-config', tr('cli.opt.noConfig', 'ignore ~/.config/malax/config.json and .malaxrc.json'))
    .option('--disable <rule...>', tr('cli.opt.disable', 'turn off rules by id'))
    .option('--disable-plugin <name...>', tr('cli.opt.disablePlugin', 'turn off built-in plugins: malax:ave, malax:cve'))
    .option('--agent <id...>', tr('cli.opt.agent', 'only scan these agents (e.g. claude-code)'))
    .option('--no-interactive', tr('cli.opt.noInteractive', 'print results and exit without the interactive list'))
    .option('--demo', tr('cli.opt.demo', 'scan a built-in fake agent with deliberately bad config'))
    .option('-v, --verbose', tr('cli.opt.verbose', 'include why/fix in plain-text output'))
    .option('--rescan', tr('cli.opt.rescan', 'scan every trace file again, even the ones unchanged since the last scan'))
    .option('--no-state', tr('cli.opt.noState', 'do not read or write scan records and the risk register (~/.local/state/malax)'))
    .option('--show-ignored', tr('cli.opt.showIgnored', 'also list findings you marked as false positives'))
    .option('--report <file>', tr('cli.opt.report', 'where to write the HTML report (default: ~/.local/state/malax/report.html)'))
    .option('--no-report', tr('cli.opt.noReport', 'do not write the HTML report'))
    .option('--no-mouse', tr('cli.opt.noMouse', 'no mouse: keep the terminal\'s own selection and stay out of the alternate screen'))
    .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES));
}

const program = new Command()
  .name('malax')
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

// ---------------------------------------------------------------------------
// Inventory report
// ---------------------------------------------------------------------------

program
  .command('report')
  .description(tr('cli.cmd.report', 'inventory of what is wired into your agents: hooks and what they do, MCP servers, add-ons such as Git AI'))
  .option('--json', tr('cli.opt.json', 'machine-readable JSON output'))
  .option('--md', tr('cli.opt.md', 'Markdown output, e.g. malax report --md > agents.md'))
  .option('--html [file]', tr('cli.opt.html', 'scan, write the HTML report with findings (default: ~/.local/state/malax/report.html) and print its path'))
  .option('--open', tr('cli.opt.open', 'open the HTML report in your browser (implies --html)'))
  .option('--path <dir>', tr('cli.opt.path', 'project directory for project-level configs'), process.cwd())
  .option('--agent <id...>', tr('cli.opt.agent', 'only scan these agents (e.g. claude-code)'))
  .option('--plugin <spec...>', tr('cli.opt.plugin', 'load a plugin: npm package, .js/.mjs module or .json rule pack'))
  .option('--no-config', tr('cli.opt.noConfig', 'ignore ~/.config/malax/config.json and .malaxrc.json'))
  .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES))
  .action(async (opts: Opts & { md?: boolean; html?: boolean | string; open?: boolean }) => {
    const home = homedir();
    const cwd = resolve(opts.path);
    if (opts.html || opts.open) {
      const scanOpts: Opts = { ...opts, severity: 'low', interactive: false, state: true, report: typeof opts.html === 'string' ? opts.html : true };
      const { plugins, disable } = await loadPlugins(scanOpts, home, cwd);
      const result = await scanWithState({ home, cwd }, plugins, { categories: CATEGORIES, disable, agents: opts.agent }, scanOpts, CATEGORIES);
      if (!result.reportFile) throw new Error(result.errors.at(-1) ?? 'no report');
      process.stdout.write(`${reportLine(result.reportFile)}\n`);
      if (opts.open) openReport(result.reportFile);
      return;
    }
    const { plugins } = await loadPlugins({ ...opts, severity: 'low', interactive: false, state: false }, home, cwd);
    const { buildInventory } = await import('./inventory.js');
    const inv = await buildInventory({ home, cwd }, plugins, { agents: opts.agent });
    if (opts.json) process.stdout.write(`${JSON.stringify(inv, null, 2)}\n`);
    else {
      const { renderInventoryText, renderInventoryMarkdown } = await import('./report/inventory.js');
      process.stdout.write(opts.md ? renderInventoryMarkdown(inv, home) : renderInventoryText(inv, home));
    }
  });

// ---------------------------------------------------------------------------
// Risk register
// ---------------------------------------------------------------------------

const STATUS_COLOR: Record<RiskStatus, (s: string) => string> = { open: c.yellow, accepted: c.cyan, ignored: c.gray, resolved: c.green };
const STATUS_EN: Record<RiskStatus, string> = { open: 'open', accepted: 'accepted', ignored: 'ignored', resolved: 'resolved' };
const statusLabel = (s: RiskStatus) => tr(`risk.status.${s}`, STATUS_EN[s]);

function riskLine(r: Risk): string {
  const sev = r.severity === 'high' ? c.red : r.severity === 'medium' ? c.yellow : c.cyan;
  const head = `  ${c.bold(r.id.padEnd(18))} ${STATUS_COLOR[r.status](padDisplay(statusLabel(r.status), 9))} ${sev(padDisplay(sevLabel(r.severity), 7))} ${r.title}`;
  const lines = [head, `${' '.repeat(21)}${c.gray(r.location)}`];
  const seen = tr('risk.seen', 'first seen {first} · last seen {last}', { first: r.firstSeen.slice(0, 10), last: r.lastSeen.slice(0, 10) });
  const decided = r.reason ? ` · ${tr('risk.reason', 'reason: {reason}', { reason: r.reason })}` : '';
  const until = r.until ? ` · ${tr('risk.until', 'until {date}', { date: r.until })}` : '';
  const resolvedAt = r.resolvedAt ? ` · ${tr('risk.resolvedAt', 'gone since {date}', { date: r.resolvedAt.slice(0, 10) })}` : '';
  lines.push(`${' '.repeat(21)}${c.gray(seen + decided + until + resolvedAt)}`);
  return lines.join('\n');
}

function withRegister(fn: (reg: RiskRegister, dir: string) => void | boolean): void {
  const dir = stateDir(homedir());
  const reg = loadRisks(dir);
  if (fn(reg, dir) !== false) saveRisks(dir, reg);
}

program
  .command('risks')
  .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES))
  .description(tr('cli.cmd.risks', 'list the risk register: every finding seen and what you decided about it'))
  .addOption(new Option('--status <status...>', tr('cli.opt.status', 'only these statuses')).choices(['open', 'accepted', 'ignored', 'resolved']))
  .option('--all', tr('cli.opt.allRisks', 'include resolved risks'))
  .option('--json', tr('cli.opt.json', 'machine-readable JSON output'))
  .action((opts: { status?: RiskStatus[]; all?: boolean; json?: boolean }) => {
    const reg = loadRisks(stateDir(homedir()));
    const wanted = new Set<RiskStatus>(opts.status ?? (opts.all ? ['open', 'accepted', 'ignored', 'resolved'] : ['open', 'accepted', 'ignored']));
    const now = new Date();
    const risks = Object.values(reg.risks)
      .map((r) => (r.status === 'accepted' && !acceptanceActive(r, now) ? { ...r, status: 'open' as RiskStatus } : r))
      .filter((r) => wanted.has(r.status))
      .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.status.localeCompare(b.status) || a.title.localeCompare(b.title));
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(risks, null, 2)}\n`);
      return;
    }
    if (risks.length === 0) {
      process.stdout.write(`${tr('risk.none', 'No risks recorded yet. Run `malax scan` first.')}\n`);
      return;
    }
    const counts = new Map<RiskStatus, number>();
    for (const r of Object.values(reg.risks)) counts.set(r.status, (counts.get(r.status) ?? 0) + 1);
    process.stdout.write(`\n${risks.map(riskLine).join('\n\n')}\n\n`);
    const summary = (['open', 'accepted', 'ignored', 'resolved'] as RiskStatus[]).map((s) => `${counts.get(s) ?? 0} ${statusLabel(s)}`).join(' · ');
    process.stdout.write(`${c.gray(`  ${summary}`)}\n${c.gray(`  ${tr('risk.hint', 'malax accept <id> --reason "…"  ·  malax ignore <id> --reason "…"  ·  malax reopen <id>')}`)}\n\n`);
  });

function decide(ids: string[], apply: (r: Risk) => void, done: [key: string, en: string]): void {
  withRegister((reg) => {
    const { found, missing, ambiguous } = findRisks(reg, ids);
    for (const id of missing) process.stderr.write(`${c.red('✖')} ${tr('risk.missing', 'No risk with id {id}. Run `malax risks` to see the ids.', { id })}\n`);
    for (const id of ambiguous) process.stderr.write(`${c.red('✖')} ${tr('risk.ambiguous', '{id} matches more than one risk. Use more of the id.', { id })}\n`);
    if (missing.length || ambiguous.length) process.exitCode = 1;
    const stamp = new Date().toISOString();
    for (const r of found) {
      apply(r);
      r.decidedAt = stamp;
      process.stdout.write(`${c.green('✔')} ${tr(done[0], done[1], { id: r.id, title: r.title })}\n`);
    }
    return found.length > 0;
  });
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;

program
  .command('accept <id...>')
  .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES))
  .description(tr('cli.cmd.accept', 'accept a known risk: it stays listed but no longer counts against the score or --fail-on'))
  .requiredOption('--reason <text>', tr('cli.opt.reason', 'why (kept in the register)'))
  .option('--until <date>', tr('cli.opt.until', 'the acceptance expires on this date (YYYY-MM-DD) and the risk is open again'))
  .action((ids: string[], opts: { reason: string; until?: string }) => {
    if (opts.until && !DATE.test(opts.until)) throw new Error(tr('risk.badDate', '--until takes a date like 2027-03-31'));
    decide(ids, (r) => {
      r.status = 'accepted';
      r.reason = opts.reason;
      if (opts.until) r.until = opts.until;
      else delete r.until;
    }, ['risk.accepted', 'Accepted {id}: {title}']);
  });

program
  .command('ignore <id...>')
  .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES))
  .description(tr('cli.cmd.ignore', 'mark a finding as a false positive: it is hidden and no longer counts'))
  .requiredOption('--reason <text>', tr('cli.opt.reason', 'why (kept in the register)'))
  .action((ids: string[], opts: { reason: string }) => {
    decide(ids, (r) => {
      r.status = 'ignored';
      r.reason = opts.reason;
      delete r.until;
    }, ['risk.ignored', 'Marked {id} as a false positive: {title}']);
  });

program
  .command('reopen <id...>')
  .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES))
  .description(tr('cli.cmd.reopen', 'undo accept or ignore'))
  .action((ids: string[]) => {
    decide(ids, (r) => {
      if (r.status !== 'resolved') r.status = 'open';
      delete r.reason;
      delete r.until;
    }, ['risk.reopened', 'Reopened {id}: {title}']);
  });

program
  .command('forget')
  .addOption(new Option('--lang <locale>', tr('cli.opt.lang', 'interface language: en or zh-CN (default: from system)')).choices(LOCALES))
  .description(tr('cli.cmd.forget', 'delete the scan records so the next scan reads every trace file again (the risk register is kept)'))
  .action(() => {
    const dir = stateDir(homedir());
    saveTraceCache(dir, { version: 1, rules: '', files: {} });
    process.stdout.write(`${c.green('✔')} ${tr('cli.forget.done', 'Scan records cleared.')}\n`);
  });

program
  .command('fix')
  .description(tr('cli.cmd.fix', 'guided remediation (coming in v0.4)'))
  .action(() => {
    process.stdout.write(tr('cli.fix.unavailable', 'malax fix is not available yet. Run `malax scan` and follow the "Fix" hint on each finding.\n'));
  });

program.parseAsync().catch((e: Error) => {
  process.stderr.write(`${c.red(tr('cli.error', 'error'))} ${e.message}\n`);
  process.exitCode = 2;
});
