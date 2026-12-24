import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import type { AgentAdapter, ScanContext, Target, ToolTarget } from '../types.js';
import { isObject, readJson, tildify } from '../util.js';
import { isSqliteFile } from '../sqlite.js';
import { isDir } from './common.js';
import { dataStores, gitConfigEntries, hookIntegrations, logFiles, networkFromLogs, processes, shellRcLines, shims } from './tools.js';

/**
 * Git AI (https://usegitai.com): a git extension that records which lines AI agents wrote.
 * It installs hooks into Claude Code, Codex, Cursor and others that hand it every tool call,
 * adds itself to PATH, hooks git through trace2, and runs a background daemon. malax reports
 * that footprint and scans what it stores (agent commands, metrics) like any other trace.
 */
const home = (ctx: ScanContext) => join(ctx.home, '.git-ai');
const OWNS = /(?:^|[\s/"'\\])git-ai(?:\.exe)?["']?\s+checkpoint\b/;

async function version(ctx: ScanContext): Promise<string | undefined> {
  const dir = join(home(ctx), 'logs', 'install');
  let newest: { v: string; t: number } | undefined;
  for (const name of await readdir(dir).catch(() => [] as string[])) {
    const file = join(dir, name);
    try {
      const m = /Installed Git AI v(\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.]*[0-9A-Za-z])?)/.exec(await readFile(file, 'utf8'));
      const t = (await stat(file)).mtimeMs;
      if (m && (!newest || t > newest.t)) newest = { v: m[1]!, t };
    } catch {
      /* skip */
    }
  }
  return newest?.v;
}

/** Its SQLite stores and logs, scanned as traces (they hold the agent commands it recorded). */
async function dataFiles(ctx: ScanContext): Promise<string[]> {
  const internal = join(home(ctx), 'internal');
  const out: string[] = [];
  for (const name of await readdir(internal).catch(() => [] as string[])) {
    const file = join(internal, name);
    if (isSqliteFile(file)) out.push(file);
  }
  return [...out, ...(await logFiles([join(home(ctx), 'logs'), join(internal, 'daemon', 'logs')]))];
}

export const gitAi: AgentAdapter = {
  id: 'git-ai',
  name: 'Git AI',
  kind: 'tool',
  owns: (command) => OWNS.test(command),
  detect: (ctx) => isDir(home(ctx)),

  async collect(ctx: ScanContext): Promise<Target[]> {
    const root = home(ctx);
    const settings = (await readJson<Record<string, unknown>>(join(root, 'config.json'))) ?? {};
    const rc = await shellRcLines(ctx, '.git-ai');
    const onPath = rc.some((l) => /\bPATH\b/.test(l.text)) || (process.env.PATH ?? '').split(':').includes(join(root, 'bin'));
    const tool: ToolTarget = {
      kind: 'tool',
      agent: 'git-ai',
      id: 'git-ai',
      name: 'Git AI',
      version: await version(ctx),
      homepage: 'https://usegitai.com',
      home: tildify(root, ctx.home),
      location: tildify(root, ctx.home),
      integrations: await hookIntegrations(ctx, (c) => OWNS.test(c)),
      shellRc: rc,
      gitConfig: await gitConfigEntries(ctx, '.git-ai'),
      shims: onPath ? await shims(join(root, 'bin')) : [],
      dataStores: await dataStores(ctx, join(root, 'internal')),
      settings: isObject(settings) ? settings : {},
      telemetryOff: settings.telemetry_oss === 'off',
      network: await networkFromLogs(await logFiles([join(root, 'logs'), join(root, 'internal', 'daemon', 'logs')])),
      processes: ctx.home === process.env.HOME ? await processes(/\.git-ai\/bin\/git-ai\b|(?:^|\/)git-ai\s+bg\b/) : [],
    };
    return [tool];
  },

  traceFiles: dataFiles,
};
