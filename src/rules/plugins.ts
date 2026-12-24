import { defineRule, type Rule } from '../types.js';
import { tr } from '../i18n/index.js';

/** Marketplaces maintained by the agent vendors themselves. */
export const OFFICIAL_SOURCES = [
  'github:anthropics/claude-plugins-official',
  'github:anthropics/claude-code',
  // Marketplaces that ship inside Codex (the adapter only reports these for Codex-managed paths).
  'openai:openai-bundled',
  'openai:openai-curated',
  'openai:openai-curated-remote',
  'openai:openai-primary-runtime',
];

export const pluginRules: Rule<'plugin'>[] = [
  defineRule({
    id: 'MALAX-P001',
    refs: { owaspAsi: ['ASI04'], owaspMcp: ['MCP04'], cwe: ['CWE-829'] },
    kind: 'plugin',
    severity: 'low',
    title: 'Plugins installed from a third-party marketplace',
    why: 'Plugins can add hooks, MCP servers and instructions that run with your permissions. Third-party marketplaces are not reviewed by the agent vendor.',
    fix: 'Review what each plugin installs (`malax hooks`, `malax plugins`) and remove the ones you no longer use.',
    check: (t) => {
      if (!t.source || OFFICIAL_SOURCES.includes(t.source)) return false;
      return { title: tr('MALAX-P001.title.source', 'Plugins installed from third-party marketplace {source}', { source: t.source }), evidence: `${t.name}${t.version ? `@${t.version}` : ''}`, key: t.source };
    },
  }),
];
