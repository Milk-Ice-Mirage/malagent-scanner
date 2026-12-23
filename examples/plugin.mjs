// A JavaScript plugin: full control over matching, and it can add support for new agents.
// Load it with `mala --plugin ./examples/plugin.mjs`, or list it in .malarc.json.
//
// In TypeScript, import the helpers for type checking:
//   import { definePlugin, defineRule } from 'malagent-scanner';

/** @type {import('malagent-scanner').MalaPlugin} */
export default {
  name: 'example-plugin',
  version: '0.1.0',

  rules: [
    {
      id: 'EXAMPLE-001',
      kind: 'command',
      severity: 'medium',
      title: 'Hook runs with sudo',
      why: 'A hook fires automatically. Running it as root turns any bug or injection into full system access.',
      fix: 'Drop sudo, or move the privileged step out of the hook.',
      // Return false/null for no match, true for a match with the rule defaults,
      // or one or more { title, severity, evidence, location, key } objects.
      check: (t) => t.source === 'hook' && /(^|[\s;&|])sudo\s/.test(t.command) && { evidence: t.command },
    },
    {
      id: 'EXAMPLE-002',
      kind: 'instruction',
      severity: 'low',
      title: 'Very large skill file',
      why: 'Huge instruction files are hard to review and can hide unexpected content.',
      fix: 'Split the skill or review it carefully.',
      check: (t) => t.type === 'skill' && t.text.length > 50_000 && { title: `Skill "${t.name}" is ${Math.round(t.text.length / 1000)} KB` },
    },
  ],

  // Agents collect targets from an agent's config; every rule then runs on them.
  agents: [
    // {
    //   id: 'my-agent',
    //   name: 'My Agent',
    //   detect: async (ctx) => existsSync(join(ctx.home, '.my-agent')),
    //   collect: async (ctx) => [ { kind: 'command', agent: 'my-agent', source: 'hook', command: '...', location: '~/.my-agent/config.json' } ],
    //   traceFiles: async (ctx) => [ join(ctx.home, '.my-agent', 'history.log') ],
    // },
  ],
};
