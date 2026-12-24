import { defineRule, type Rule } from '../types.js';
import { findSecrets, mask, secretName } from './secrets.js';
import { tr } from '../i18n/index.js';

export const traceRules: Rule<'trace-line'>[] = [
  defineRule({
    id: 'MALAX-T001',
    refs: { owaspAsi: ['ASI03'], owaspMcp: ['MCP01', 'MCP08'], cwe: ['CWE-532'] },
    kind: 'trace-line',
    severity: 'high',
    title: 'Credential stored in agent trace',
    why: 'Agent transcripts and logs are kept in plain text, often for weeks. Anyone or anything that can read your home directory, including other agents, can read the credential.',
    fix: 'Rotate the credential. Then delete the affected transcripts, or shorten how long your agent keeps them.',
    check: (t) =>
      findSecrets(t.text).map(({ pattern, value }) => ({
        title:
          pattern.id === 'env-assignment'
            ? tr('MALAX-T001.title.env', 'Credential in an environment variable found in agent traces')
            : tr('MALAX-T001.title.secret', '{secret} found in agent traces', { secret: secretName(pattern) }),
        evidence: mask(value),
        key: value,
      })),
  }),
];
