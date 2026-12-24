import type { MalaxPlugin } from '../../types.js';
import { corePlugin } from '../../core.js';
import { avePlugin } from './ave.js';
import { createCvePlugin } from './cve.js';

export const BUILTIN_NAMES = ['malax:core', 'malax:ave', 'malax:cve'] as const;

/** Plugins that ship with malax and load by default. Turn one off with --disable-plugin or "disablePlugins". */
export function builtinPlugins(home: string, disabled: string[] = []): MalaxPlugin[] {
  const all: MalaxPlugin[] = [corePlugin, avePlugin, createCvePlugin(home)];
  return all.filter((p) => !disabled.includes(p.name));
}
