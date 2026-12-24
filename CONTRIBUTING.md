# Contributing

Contributions are welcome, especially:

- New **detection rules**, with examples of what they catch
- Support for **more agents** and their config and trace locations
- Reports of **false positives**
- **Translations**

Development:

```bash
npm install
npm run dev -- --demo      # run from source
npm test                   # vitest
npm run typecheck
npm run build
npm run build-data         # refresh the bundled AVE catalog and advisory snapshot
npm run crosswalk          # regenerate crosswalks/malax-to-ave.json
```

malax is built with TypeScript, [Ink](https://github.com/vadimdemedes/ink) and React. Project layout:

```text
src/
  cli.tsx              commands and options
  engine.ts            runs rules over targets, dedupes, scores
  types.ts             public plugin API (targets, rules, agents)
  core.ts              the malax:core plugin
  agents/              agent adapters (claude-code.ts, codex.ts) and shared helpers (common.ts)
  rules/               malax:core rules, by target kind
  plugins/             plugin loader and JSON rule packs
  plugins/builtin/     malax:ave, malax:cve and the OSV client
  data/                bundled AVE catalog and advisory snapshot
  ui/App.tsx           the TUI
  report/              text and SARIF output
  i18n/                translations (English inline, zh-CN.ts)
  standards.ts         AVE / OWASP / CWE catalogs
scripts/               build-data.ts, crosswalk.ts
test/                  unit and integration tests
```

Please open an issue to discuss larger changes first.

## Reporting a vulnerability

Found a vulnerability in malax itself? Please **don't** open a public issue. Report it privately through [GitHub Security Advisories](https://github.com/Milk-Ice-Mirage/malax/security/advisories/new).
