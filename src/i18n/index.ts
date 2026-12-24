import { zhCN } from './zh-CN.js';

export type Locale = 'en' | 'zh-CN';
export const LOCALES: Locale[] = ['en', 'zh-CN'];

export type Messages = Record<string, string>;

/**
 * English is the source language: English text lives inline next to the code
 * (rule definitions, UI) and is passed as the fallback. Other locales override by key.
 */
const catalogs: Record<string, Messages> = { en: {}, 'zh-CN': { ...zhCN } };

let current: Locale = 'en';

export function setLocale(locale: Locale): void {
  current = locale;
}

export function getLocale(): Locale {
  return current;
}

/** Normalize "zh_CN.UTF-8", "zh-Hans", "zh" → "zh-CN"; anything else → "en". */
export function normalizeLocale(raw: string | undefined): Locale | undefined {
  if (!raw) return undefined;
  const v = raw.trim().toLowerCase().replace('_', '-');
  if (v === 'c' || v === 'posix' || v === '') return undefined;
  if (v.startsWith('zh')) return 'zh-CN';
  if (v.startsWith('en')) return 'en';
  return undefined;
}

/** --lang flag, then MALAX_LANG, then the usual POSIX variables, then the OS locale. */
export function detectLocale(flag?: string, env: NodeJS.ProcessEnv = process.env): Locale {
  return (
    normalizeLocale(flag) ??
    normalizeLocale(env.MALAX_LANG) ??
    normalizeLocale(env.LC_ALL) ??
    normalizeLocale(env.LC_MESSAGES) ??
    normalizeLocale(env.LANG) ??
    normalizeLocale(Intl.DateTimeFormat().resolvedOptions().locale) ??
    'en'
  );
}

/** Merge extra messages, e.g. translations shipped by a plugin. */
export function addMessages(locale: string, messages: Messages): void {
  const l = normalizeLocale(locale) ?? locale;
  catalogs[l] = { ...(catalogs[l] ?? {}), ...messages };
}

function interpolate(s: string, params?: Record<string, string | number>): string {
  if (!params) return s;
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (k in params ? String(params[k]) : m));
}

/**
 * Translate `key`, falling back to the English text.
 *   tr('ui.score', 'Score')
 *   tr('MALAX-M001.title.pkg', 'MCP server "{name}" runs {pkg}', { name, pkg })
 */
export function tr(key: string, fallback: string, params?: Record<string, string | number>): string {
  const s = catalogs[current]?.[key] ?? fallback;
  return interpolate(s, params);
}
