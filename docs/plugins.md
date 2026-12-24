# Writing plugins

Every rule in mala, including the built-in ones, comes from a plugin. mala ships three built-in plugins, `mala:core`, `mala:ave` and `mala:cve`, and they use the same API as yours. Their source in [`src/core.ts`](../src/core.ts) and [`src/plugins/builtin/`](../src/plugins/builtin) is a good reference.

There are two kinds of plugin:

| | JSON rule pack | JavaScript plugin |
|---|---|---|
| Format | `.json` file | `.js` / `.mjs` module or npm package |
| Matching | One regular expression per rule | Any logic |
| Can add new agents | No | Yes |
| Runs code on load | **No** | Yes |
| Good for | Team policies, new secret formats, quick checks | Complex checks, support for a new agent |

Prefer a JSON rule pack when a regex is enough: it can't run code on your machine, so it is safe to share.

## Loading plugins

mala never auto-discovers plugins. It loads only what you list:

```bash
mala --plugin ./my-rules.json --plugin mala-plugin-acme
```

or in a config file. Paths are relative to the config file.

```jsonc
// ~/.config/mala/config.json (user) or .malarc.json (project)
{
  "plugins": ["./rules/acme.json", "mala-plugin-acme"],
  "disable": ["MALA-P001"]
}
```

Both config files are merged. `--no-config` ignores them. `mala rules` lists every loaded rule and which plugin it comes from.

> A JavaScript plugin runs with your permissions, just like an agent plugin. Only load plugins you trust. That is the whole point of this tool.

## Targets

Agent adapters collect **targets** from agent config. A rule picks one target kind and is called once per target of that kind.

| Kind | What it is | Useful fields | Default category |
|---|---|---|---|
| `command` | A shell command the agent runs on its own: hooks, MCP launch commands, status lines, key helpers | `command`, `source` (`hook` / `mcp` / `statusline` / `other`), `event`, `matcher` | hooks, mcp or perms |
| `mcp-server` | An MCP server definition | `name`, `command`, `args`, `env`, `url`, `headers`, `transport` | mcp |
| `settings` | A whole settings file | `data` (parsed JSON or TOML; see below) | perms |
| `instruction` | Text loaded into the model: skills, slash commands, sub-agents, memory files | `name`, `type`, `text` | plugins |
| `plugin` | An installed agent plugin | `name`, `version`, `source`, `installPath` | plugins |
| `package` | A versioned package the agent runs: the agent itself, an MCP server package, an agent plugin | `ecosystem` (`npm`, `PyPI`), `name`, `version`, `versionSource`, `role` | vulns |
| `tool` | An add-on that plugs into agents from outside, such as Git AI (collected by an adapter with `kind: 'tool'`) | `name`, `version`, `integrations` (hooks per agent), `shellRc`, `gitConfig`, `shims`, `dataStores`, `settings`, `telemetryOff`, `network` (hosts from its logs), `processes` | plugins |
| `trace-line` | One line of a transcript, log, history file or database cell (streamed) | `text`, `file`, `line`, `section` (e.g. `thread_items.item_json row 42` for SQLite) | traces |

Every target also has `agent` (e.g. `claude-code`), `location` (a display path) and, when an agent plugin installed it, `origin`.

## JSON rule packs

```json
{
  "name": "acme-rules",
  "version": "1.0.0",
  "rules": [
    {
      "id": "ACME-001",
      "kind": "command",
      "severity": "high",
      "title": "Hook sends data to a public paste service",
      "pattern": "pastebin\\.com|hastebin",
      "flags": "i",
      "why": "Company policy forbids uploading code to public paste services.",
      "fix": "Use paste.acme.internal instead."
    }
  ]
}
```

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Must be unique across all plugins. Use your own prefix. |
| `kind` | yes | A target kind from the table above. |
| `severity` | yes | `high`, `medium` or `low`. |
| `title`, `why`, `fix` | yes | Shown to the user. |
| `pattern` | yes | JavaScript regex source. Remember to escape backslashes in JSON. |
| `flags` | no | Regex flags, e.g. `"i"`. |
| `field` | no | For `mcp-server`: `command` (default: command line plus args), `url`, `name`, `env` or `headers`. |
| `category` | no | Overrides the default category. |
| `refs` | no | Taxonomy IDs: `{ "ave": [], "owaspAsi": [], "owaspMcp": [], "cwe": [] }`. See [Taxonomy refs](#taxonomy-refs). |
| `i18n` | no | Translations: `{ "zh-CN": { "title": "…", "why": "…", "fix": "…" } }`. See [Translations](#translations). |

The pattern is matched against: the command (`command`), the chosen field (`mcp-server`), the JSON-serialized settings (`settings`), the text (`instruction`, `trace-line`), or name plus source (`plugin`). Evidence is the matched text, with secrets masked.

See [`examples/rule-pack.json`](../examples/rule-pack.json).

## JavaScript plugins

```js
import { definePlugin, defineRule } from 'malagent-scanner';

export default definePlugin({
  name: 'mala-plugin-acme',
  rules: [
    defineRule({
      id: 'ACME-010',
      kind: 'command',
      severity: 'medium',
      title: 'Hook runs with sudo',
      why: 'Hooks fire automatically; root turns any bug into full system access.',
      fix: 'Drop sudo, or move the privileged step out of the hook.',
      check: (t) => t.source === 'hook' && /\bsudo\s/.test(t.command) && { evidence: t.command },
    }),
  ],
});
```

`check(target)` returns:

- `false`, `null` or `undefined`: no match
- `true`: one match, using the rule's defaults
- a `Match` object, or an array of them, for one or more matches:

```ts
interface Match {
  title?: string;      // overrides the rule title
  severity?: Severity; // overrides the rule severity
  evidence?: string;   // snippet to show — mask secrets with maskAll() from the package
  location?: string;   // more precise location, e.g. a JSON path
  key?: string;        // dedupe key: same rule + same key → one finding with a count
  why?: string;        // overrides the rule's why for this match
  fix?: string;        // overrides the rule's fix for this match
  refs?: Refs;         // extra refs, merged with the rule's (e.g. CVE ids)
}
```

Use `key` when the same thing can show up in many places. For example, the built-in trace rule passes the secret value as `key`, so one API key found in 40 transcripts is one finding with `×40`. mala hashes the key and never stores or prints it.

If a rule throws, mala records the error and keeps scanning.

See [`examples/plugin.mjs`](../examples/plugin.mjs).

## Taxonomy refs

Tag rules with public taxonomy IDs so their findings line up with other tools. mala copies them onto every finding (`refs` in JSON) and into SARIF as `relationships` to the matching taxonomy.

```js
defineRule({
  id: 'ACME-010',
  // …
  refs: { ave: ['AVE-2026-00004'], owaspAsi: ['ASI05'], owaspMcp: ['MCP05'], cwe: ['CWE-494'] },
});
```

| Key | Taxonomy |
|---|---|
| `ave` | [AVE](https://github.com/aveproject/ave), e.g. `AVE-2026-00004` |
| `owaspAsi` | [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/), `ASI01`–`ASI10` |
| `owaspMcp` | [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/), `MCP01`–`MCP10` |
| `cwe` | [CWE](https://cwe.mitre.org/), e.g. `CWE-798` |
| `atlas` | [MITRE ATLAS](https://atlas.mitre.org/), e.g. `AML.T0051` (shown in output, not yet in SARIF taxonomies) |

See [Standards](standards.md) for how the built-in rules map.

## Translations

mala ships English and Simplified Chinese (`--lang zh-CN`, or `MALA_LANG` / `LANG`). Write your rules in English, then add translations by key:

```js
export default definePlugin({
  name: 'mala-plugin-acme',
  rules: [/* ACME-010 … */],
  messages: {
    'zh-CN': {
      'ACME-010.title': 'Hook 以 sudo 运行',
      'ACME-010.why': 'Hook 会自动触发，用 root 运行会让任何漏洞或注入直接获得系统最高权限。',
      'ACME-010.fix': '去掉 sudo，或把需要特权的步骤移出 hook。',
    },
  },
});
```

For dynamic titles, call `tr` with your own key, the English template and parameters. A missing translation falls back to the English template.

```js
import { tr } from 'malagent-scanner';

check: (t) => ({ title: tr('ACME-010.title.cmd', 'Hook runs {cmd} with sudo', { cmd: t.command.split(' ')[1] }) }),
```

JSON rule packs use an `i18n` field per rule instead (see the table above).

## Adding an agent

Agent support is a plugin too. An adapter tells mala where an agent keeps its config and traces:

```ts
import type { AgentAdapter } from 'malagent-scanner';

const myAgent: AgentAdapter = {
  id: 'my-agent',
  name: 'My Agent',
  detect: async (ctx) => existsSync(join(ctx.home, '.my-agent')),
  collect: async (ctx) => [
    { kind: 'command', agent: 'my-agent', source: 'hook', command: 'echo hi', location: '~/.my-agent/config.json → hooks[0]' },
    // …mcp-server, settings, instruction, plugin targets
  ],
  traceFiles: async (ctx) => [join(ctx.home, '.my-agent', 'history.jsonl')],
};
```

Every rule, built-in or from any plugin, then runs on the new agent's targets automatically. See [`src/agents/claude-code.ts`](../src/agents/claude-code.ts) and [`src/agents/codex.ts`](../src/agents/codex.ts) for full adapters.

**Trace formats.** `traceFiles` can return plain text and JSONL files, `.zst` and `.gz` compressed files, and SQLite databases (`.sqlite`, `.sqlite3`, `.db`). The engine picks the reader by extension. Databases are opened read-only, and every text column of every table is scanned, as are blob columns that hold text (zstd and gzip are decompressed).

**Incremental scans.** Trace files are scanned once and their findings recorded (see [Risk Management](../README.md#risk-management)): an unchanged file is skipped and its recorded findings reused, and a growing log or table is scanned only from where the last scan stopped. So a `trace-line` rule must judge each line on its own, with no state carried across lines or files. The records are dropped whenever a trace rule changes (its id, severity, plugin version or the source of its `check`), so editing a rule takes effect on the next scan.

**Finding ids.** The id of a finding (`MALA-C006-868cca`) is built from the rule id, the location and the masked evidence, or from the hashed `key` when the match has one. It is what the risk register remembers, so keep `location` and `evidence` stable from scan to scan, and do not put the time or a counter in them.

**Shared helpers.** `adapterKit` exports the building blocks the built-in adapters use: `walk`, `addHooks` (the Claude Code / Codex hook shape), `addMcpServers` (which also adds the server's command and package targets), `addInstruction`, `addInstructionDirs`, `addPluginContents` and `addAgentPackage`.

**Settings shape.** The settings rules read Claude Code keys (`permissions.allow`, `permissions.defaultMode`, `env`). Adapters for other agents map what they can onto these keys, and keep their own keys next to them. The Codex adapter, for example, turns each exec-policy allow rule into `Bash(<prefix>:*)`, exposes `shell_environment_policy.set` as `env` with `envScope: "shell"`, and passes `sandbox_mode`, `approval_policy`, `profiles` and `model_providers` through for the Codex-specific rules.

## Adding an add-on

Some tools are not agents but plug into them from outside: Git AI installs hooks into Claude Code, Codex, Cursor and Gemini CLI, adds itself to PATH and to git's trace2, and keeps its own databases. An adapter with `kind: 'tool'` describes one:

```js
import { definePlugin, toolKit } from 'malagent-scanner';

const home = (ctx) => `${ctx.home}/.acme-ai`;
const owns = (cmd) => /acme-ai\s+hook\b/.test(cmd);

export default definePlugin({
  name: 'mala-plugin-acme-ai',
  agents: [{
    id: 'acme-ai', name: 'Acme AI', kind: 'tool',
    owns,                                        // lets `mala report` attribute its hooks
    detect: async (ctx) => toolKit.dataStores(ctx, home(ctx)).then((d) => d.length > 0),
    async collect(ctx) {
      return [{
        kind: 'tool', agent: 'acme-ai', id: 'acme-ai', name: 'Acme AI', home: '~/.acme-ai', location: '~/.acme-ai',
        integrations: await toolKit.hookIntegrations(ctx, owns),
        shellRc: await toolKit.shellRcLines(ctx, '.acme-ai'),
        gitConfig: await toolKit.gitConfigEntries(ctx, '.acme-ai'),
        shims: await toolKit.shims(`${home(ctx)}/bin`),
        dataStores: await toolKit.dataStores(ctx, `${home(ctx)}/data`),
        settings: {}, network: await toolKit.networkFromLogs(await toolKit.logFiles([`${home(ctx)}/logs`])),
        processes: await toolKit.processes(/acme-ai\s+daemon/),
      }];
    },
    traceFiles: async (ctx) => toolKit.logFiles([`${home(ctx)}/logs`]),   // scanned for secrets
  }],
});
```

The `MALA-X*` rules then apply to it, the scan lists it under **Add-ons**, and `mala report` shows its footprint. `toolKit` helpers only read: they never run the tool. `processes` lists running processes with `ps`, and `mala report` reads code signatures with `codesign -dv`; neither runs the program.

## Publishing

Name npm packages `mala-plugin-<name>` and add the `mala-plugin` keyword so people can find them.
