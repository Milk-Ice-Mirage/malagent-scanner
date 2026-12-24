import { definePlugin, type AnyRule } from './types.js';
import { claudeCode } from './agents/claude-code.js';
import { codex } from './agents/codex.js';
import { gitAi } from './agents/git-ai.js';
import { commandRules } from './rules/commands.js';
import { mcpRules } from './rules/mcp.js';
import { settingsRules } from './rules/settings.js';
import { instructionRules } from './rules/instructions.js';
import { pluginRules } from './rules/plugins.js';
import { traceRules } from './rules/traces.js';
import { toolRules } from './rules/tools.js';

/** Built-in rules and agents, shipped as a plugin like any other. */
export const corePlugin = definePlugin({
  name: 'malax:core',
  rules: [...commandRules, ...mcpRules, ...settingsRules, ...instructionRules, ...pluginRules, ...traceRules, ...toolRules] as AnyRule[],
  agents: [claudeCode, codex, gitAi],
});
