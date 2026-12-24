import type { MalaPlugin } from '../../types.js';
import { corePlugin } from '../../core.js';
import { avePlugin } from './ave.js';
import { createCvePlugin } from './cve.js';

export const BUILTIN_NAMES = ['mala:core', 'mala:ave', 'mala:cve'] as const;

/** Plugins that ship with mala and load by default. Turn one off with --disable-plugin or "disablePlugins". */
export function builtinPlugins(home: string, disabled: string[] = []): MalaPlugin[] {
  const all: MalaPlugin[] = [corePlugin, avePlugin, createCvePlugin(home)];
  return all.filter((p) => !disabled.includes(p.name));
}
