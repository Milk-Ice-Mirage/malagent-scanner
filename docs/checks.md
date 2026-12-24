# What malax checks

[← Back to the README](../README.md) · Website: https://milk-ice-mirage.github.io/malax/

## Rules

46 rules across six categories. Run `malax rules` for the full list.

| Category | What malax looks for |
|---|---|
| **Hooks** (and every command an agent runs on its own) | Remote script piped to a shell · obfuscated or base64-decoded execution · reads SSH keys or cloud credentials · uploads data (`curl -d`, `nc`, `/dev/tcp`) · dumps environment variables · runs a program from `/tmp`, or writes logs there · writes files without asking, and changes shell startup, SSH or autostart files (persistence) · `rm -r` on home or root · hardcoded credentials |
| **MCP servers** | Unpinned `npx` / `uvx` / `dlx` packages · typosquatted package names · plaintext credentials in `env`, `headers`, `args` or URL · plain-HTTP remote servers · listening on `0.0.0.0` · remote Docker daemons |
| **Plugins & skills** | Hidden Unicode · prompt injection ("ignore previous instructions", "do not tell the user", "bypass permissions") · jailbreak phrasing · fake permission grants and vendor impersonation · fake `<system>` markers · self-replication into `CLAUDE.md` / `AGENTS.md` · credential, PII and crypto-wallet exfiltration · exfiltration through rendered images · network and cloud-metadata probing · large encoded blobs · plugins from third-party marketplaces |
| **Permissions** | `bypassPermissions` as default mode · wildcard `Bash(*)` · broad pre-approvals (`sudo`, `rm`, `curl`, `sh`, interpreters) · plaintext credentials in settings `env` · `enableAllProjectMcpServers` · silenced dangerous-mode warning · model API endpoint redirects · Codex `danger-full-access` sandbox and `approval_policy = "never"` · Codex exec-policy prefix rules that allow more than they look (`curl`, `nc`, `git push`, `npm install`) |
| **Known vulnerabilities** | Installed Claude Code and Codex CLI versions, MCP server packages (pinned, or resolved from the npx cache) and agent plugins, matched against [OSV.dev](https://osv.dev) (GitHub Security Advisories, PYSEC) and the [MCP vulnerability-db](https://github.com/ModelContextProtocol-Security/vulnerability-db). One finding per package version, with the CVE IDs and the version to upgrade to. |
| **Add-ons** (tools that plug into agents from outside, starting with [Git AI](https://usegitai.com)) | Hooks that hand it every tool call, in each agent · requests to hosts while its telemetry setting is off (from its own logs, with what they carried: email address, hardware id) · a git `trace2` target that reports every git command · its own `git` (or other commands) ahead of the real one on PATH · and its data stores, scanned for secrets like any trace |
| **Traces** | API keys and tokens (Anthropic, OpenAI, GitHub, AWS, Slack, Google, npm, Stripe, Hugging Face), private keys, and any env-style credential (`*_TOKEN`, `*_API_KEY`, `*_SECRET`, `*_PASSWORD`) set to a random-looking value, in transcripts (`.jsonl`, `.jsonl.zst`, `.gz`), SQLite databases, shell snapshots, logs and history. Public look-alikes such as the key id in a pre-signed S3 URL or a Firebase web config are skipped. |

Rules flag only high-confidence patterns. False positives are bugs, so please [report them](https://github.com/Milk-Ice-Mirage/malax/issues).

<details>
<summary><b>What malax reads for Claude Code</b></summary>

- Settings: `~/.claude/settings.json`, `~/.claude/settings.local.json`, project `.claude/settings*.json`, managed settings
- MCP servers: `~/.claude.json` (user and per-project), project `.mcp.json`, plugin `.mcp.json`
- Hooks: settings files and plugin `hooks/hooks.json`, plus status line and API-key helper commands
- Instructions: skills, slash commands and sub-agents (user, project and plugin), `CLAUDE.md`
- Plugins: `~/.claude/plugins/installed_plugins.json` and known marketplaces
- Packages: Claude Code installs (Homebrew, global npm, native installer), the npx cache
- Traces: `~/.claude/projects/**/*.jsonl`, `history.jsonl`, shell snapshots, paste cache, debug logs

Everything is read-only.

</details>

<details>
<summary><b>What malax reads for Codex</b></summary>

All under `$CODEX_HOME` (default `~/.codex`):

- Config: `config.toml` (sandbox and approval policy, profiles, model providers, `shell_environment_policy`, `notify`) and project `.codex/config.toml`
- MCP servers: `[mcp_servers]` in config, and the `.mcp.json` of each enabled plugin
- Hooks: `hooks.json` and plugin `hooks/hooks.json`
- Exec policy: `rules/*.rules` (`prefix_rule` allow rules)
- Instructions: `AGENTS.md`, `skills/**/SKILL.md`, `~/.agents/skills`, `prompts/*.md`, plugin skills, commands and agents
- Plugins: `[plugins]` and `[marketplaces]` in config, contents from `plugins/cache`
- Packages: Codex CLI installs (global npm, Homebrew)
- Traces: `sessions/**/rollout-*.jsonl.zst`, `archived_sessions`, `history.jsonl`, `shell_snapshots`, and every text column of the SQLite databases (`thread_history_*.sqlite`, `logs_*.sqlite`, `state_*.sqlite`, `sqlite/*.db`)

Databases are opened read-only. `worktrees/` and other copies of your code are not scanned.

</details>

## Supported Agents

| Agent | Traces | Hooks | Plugins / Skills | MCP | Permissions | Known CVEs |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| Claude Code | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| OpenAI Codex (CLI and app) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Cursor | 🗓️ | — | 🗓️ | 🗓️ | 🗓️ | 🗓️ |
| Gemini CLI | 🗓️ | — | — | 🗓️ | 🗓️ | 🗓️ |

✅ supported · 🗓️ planned · — not applicable

Add-ons that plug into agents from outside are detected too: [Git AI](https://usegitai.com) today (its hooks in Claude Code, Codex, Cursor and Gemini CLI, its git and shell changes, its network traffic and data stores).

Agent support is a plugin, so you can [add your own](plugins.md#adding-an-agent). Want another agent built in? [Open an issue](https://github.com/Milk-Ice-Mirage/malax/issues).

## How It Works

```text
 agent adapters            targets                    rules (from plugins)          output
┌──────────────┐   ┌──────────────────────┐   ┌──────────────────────────┐   ┌──────────────┐
│ Claude Code  │──▶│ command · mcp-server │──▶│ malax:core   MALAX-*       │──▶│ TUI · text   │
│ Codex        │   │ settings · instruc-  │   │ malax:ave    AVE-2026-*   │   │ JSON · SARIF │
│ (your own…)  │   │ tion · plugin ·      │   │ malax:cve    MALAX-V001    │   └──────────────┘
└──────────────┘   │ package · trace-line │   │ your plugins …           │
                   └──────────────────────┘   └──────────────────────────┘
```

An **agent adapter** knows where an agent keeps its config and turns it into typed **targets**. **Rules** each pick one target kind and return matches. The engine dedupes the matches (one leaked key in 40 transcripts is one finding, ×40), attaches standard IDs and translations, and scores the result. Traces are streamed line by line, so large histories are fine: compressed transcripts are decompressed on the fly, and SQLite databases are read row by row. For scale, a full scan of a machine with both agents (1,164 trace files and databases, 2.2 million lines) takes about a minute.

## Privacy

- **Scans are offline and read-only.** `malax`, `malax scan` and every category command read local files and make no network requests.
- **`malax update-db` is the only command that goes online.** It downloads advisories from osv.dev and the MCP vulnerability-db into `~/.cache/malax/osv.json`. By default it asks only about a curated list of public agent-ecosystem packages. `--with-installed` also asks about the packages found on your machine, which sends their names to osv.dev.
- **Secrets are never printed in full**, in any output format. Deduplication keys are hashed and never stored.
- **Agent databases are opened read-only**, and malax never writes to an agent's files.
- **malax's own state stays local.** The risk register and the scan records (`~/.local/state/malax`, mode `0600`) hold masked findings and file hashes only. `--no-state` turns them off; deleting the folder resets them.
- **Paths in SARIF** use a `HOME` base instead of your real home directory.
- **No telemetry**, no account.

## FAQ

**Does it send my data anywhere?**
No. Scans never touch the network. Only `malax update-db` goes online, and only when you run it. See [Privacy](#privacy).

**Will it delete my transcripts or change my config?**
No. Scans never change an agent's files. The only files malax writes are its own, under `~/.local/state/malax` (turn that off with `--no-state`). The planned `malax fix` will ask before each change.

**How fresh is the CVE data?**
The bundled snapshot is refreshed with each release. Run `malax update-db` for the latest advisories.

**Is this a replacement for antivirus or secret scanners like gitleaks?**
No, it complements them. Those tools don't know where agents keep their configs, hooks and transcripts, or what a risky hook or MCP setup looks like. malax does.

**Why "malax"?**
*malax* is a **mal**icious-**a**gent **x**-ray: it looks through your agents for what could hurt you. It also starts with *málà* (麻辣), numbing-and-spicy in Chinese 🌶️: a checkup with a bit of a kick.
