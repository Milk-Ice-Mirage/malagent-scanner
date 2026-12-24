import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { MalaxPlugin } from '../types.js';
import { exists, isObject, readJson } from '../util.js';
import { compilePack, validatePack } from './declarative.js';

export interface MalaxConfig {
  /** Plugin specs: npm package names, or paths to .js/.mjs plugins or .json rule packs. */
  plugins?: string[];
  /** Rule ids to turn off. */
  disable?: string[];
  /** Built-in plugins to turn off, e.g. "malax:cve". */
  disablePlugins?: string[];
}

export interface LoadedConfig {
  config: MalaxConfig;
  /** Directory relative plugin paths resolve against, per spec. */
  bases: Map<string, string>;
  files: string[];
}

/** Config files, lowest precedence first. Plugins are merged; nothing is auto-discovered. */
export function configFiles(home: string, cwd: string): string[] {
  return [join(home, '.config', 'malax', 'config.json'), join(cwd, '.malaxrc.json')];
}

export async function loadConfig(home: string, cwd: string): Promise<LoadedConfig> {
  const config: MalaxConfig = { plugins: [], disable: [], disablePlugins: [] };
  const bases = new Map<string, string>();
  const files: string[] = [];
  for (const file of configFiles(home, cwd)) {
    if (!(await exists(file))) continue;
    const raw = await readJson(file);
    if (!isObject(raw)) throw new Error(`Invalid config ${file}: expected a JSON object`);
    files.push(file);
    for (const p of asStrings(raw.plugins, file, 'plugins')) {
      if (!config.plugins!.includes(p)) config.plugins!.push(p);
      bases.set(p, dirname(file));
    }
    config.disable!.push(...asStrings(raw.disable, file, 'disable'));
    config.disablePlugins!.push(...asStrings(raw.disablePlugins, file, 'disablePlugins'));
  }
  return { config, bases, files };
}

function asStrings(v: unknown, file: string, key: string): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) throw new Error(`Invalid config ${file}: "${key}" must be an array of strings`);
  return v as string[];
}

function isPathSpec(spec: string): boolean {
  return spec.startsWith('.') || spec.startsWith('~') || isAbsolute(spec);
}

/** Resolve an npm package to its ESM entry file, searching node_modules upward from base. */
async function resolvePackage(spec: string, base: string): Promise<string> {
  try {
    return createRequire(join(base, 'noop.js')).resolve(spec);
  } catch {
    /* ESM-only packages: resolve by hand */
  }
  let dir = resolve(base);
  for (;;) {
    const pkgDir = join(dir, 'node_modules', spec);
    const pkg = await readJson<Record<string, unknown>>(join(pkgDir, 'package.json'));
    if (pkg) {
      const entry = exportEntry(pkg.exports) ?? (typeof pkg.module === 'string' ? pkg.module : undefined) ?? (typeof pkg.main === 'string' ? pkg.main : 'index.js');
      return join(pkgDir, entry);
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error(`Cannot find plugin package "${spec}". Install it next to your config (npm i -D ${spec}).`);
}

function exportEntry(exp: unknown): string | undefined {
  if (typeof exp === 'string') return exp;
  if (!isObject(exp)) return undefined;
  const root = '.' in exp ? exp['.'] : exp;
  if (typeof root === 'string') return root;
  if (isObject(root)) {
    for (const k of ['import', 'node', 'default']) {
      const v = root[k];
      if (typeof v === 'string') return v;
      if (isObject(v) && typeof v.default === 'string') return v.default;
    }
  }
  return undefined;
}

export function validatePlugin(mod: unknown, origin: string): MalaxPlugin {
  const m = isObject(mod) ? mod : {};
  const p = (isObject(m.default) ? m.default : isObject(m.plugin) ? m.plugin : m) as Partial<MalaxPlugin>;
  const fail = (msg: string): never => {
    throw new Error(`Invalid plugin ${origin}: ${msg}`);
  };
  if (typeof p.name !== 'string' || !p.name) fail('missing "name"');
  if (p.rules !== undefined && !Array.isArray(p.rules)) fail('"rules" must be an array');
  if (p.agents !== undefined && !Array.isArray(p.agents)) fail('"agents" must be an array');
  (p.rules ?? []).forEach((r, i) => {
    if (!isObject(r) || typeof r.id !== 'string' || typeof r.kind !== 'string' || typeof r.check !== 'function') {
      fail(`rules[${i}] needs "id", "kind" and a "check" function`);
    }
  });
  (p.agents ?? []).forEach((a, i) => {
    if (!isObject(a) || typeof a.id !== 'string' || typeof a.detect !== 'function' || typeof a.collect !== 'function') {
      fail(`agents[${i}] needs "id", "detect" and "collect"`);
    }
  });
  return p as MalaxPlugin;
}

/**
 * Load one plugin spec.
 * - `*.json` → declarative rule pack (no code is executed)
 * - other paths → JS/TS module, default export or `plugin` export
 * - bare names → npm package
 */
export async function loadPlugin(spec: string, base: string, home: string): Promise<MalaxPlugin> {
  if (isPathSpec(spec)) {
    const file = spec.startsWith('~') ? join(home, spec.slice(1)) : resolve(base, spec);
    if (!(await exists(file))) throw new Error(`Plugin not found: ${file}`);
    if (file.endsWith('.json')) {
      const raw = JSON.parse(await readFile(file, 'utf8'));
      return compilePack(validatePack(raw, file));
    }
    return validatePlugin(await import(pathToFileURL(file).href), file);
  }
  const entry = await resolvePackage(spec, base);
  if (entry.endsWith('.json')) {
    return compilePack(validatePack(JSON.parse(await readFile(entry, 'utf8')), spec));
  }
  return validatePlugin(await import(pathToFileURL(entry).href), spec);
}
