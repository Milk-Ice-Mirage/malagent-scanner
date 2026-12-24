/**
 * Public API for plugin authors and programmatic use.
 *
 *   import { definePlugin, defineRule } from 'malagent-scanner';
 */
export * from './types.js';
export { runScan, Registry, defaultCategory, type ScanOptions, type ScanEvent, type ScanResult } from './engine.js';
export { corePlugin } from './core.js';
export { claudeCode } from './agents/claude-code.js';
export { codex, parsePrefixRules } from './agents/codex.js';
export * as adapterKit from './agents/common.js';
export { findSecrets, mask, maskAll, SECRET_PATTERNS } from './rules/secrets.js';
export { compilePack, validatePack, type DeclarativePack, type DeclarativeRule } from './plugins/declarative.js';
export { score, grade } from './score.js';
export { tr, getLocale, type Locale } from './i18n/index.js';
export { AVE, OWASP_ASI, OWASP_MCP, CWE, TAXONOMIES } from './standards.js';
