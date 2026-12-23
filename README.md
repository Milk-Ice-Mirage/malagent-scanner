# 🌶️ malagent-scanner

> **mala** — a security checkup for your AI agents.
> 给你的 Agent 来一次「麻辣体检」：扫描 agent 留下的痕迹，以及有风险的插件、MCP server 和 hooks。

AI coding agents (Claude Code, Codex, Cursor, Gemini CLI, …) now run with shell access, read your files, and load third-party plugins, skills, MCP servers and hooks. They also leave a lot behind: transcripts, logs, cached credentials, config files.

`malagent-scanner` audits all of that, gives your machine a health score, and tells you what to fix — think *antivirus checkup*, but for the agent era.

> **Status:** 🚧 Early design. Nothing is implemented yet; the commands below are the planned interface.

## Why

- **Traces** — agent transcripts and logs may contain secrets, tokens, internal code and private data, often stored in plain text in your home directory.
- **Plugins / skills / MCP servers** — installed from anywhere, run with your permissions, and can exfiltrate data or inject prompts.
- **Hooks** — shell commands that run automatically on agent events. A malicious or careless hook runs silently, every time.
- **Config drift** — overly broad permission allowlists, auto-approve modes, and disabled sandboxes accumulate over time.

## Install (planned)

```bash
npm i -g malagent-scanner      # provides the `mala` command
```

## Usage (planned)

```bash
mala scan            # full checkup with a score (e.g. "72/100, 3 high-risk hooks")
mala traces          # agent traces: transcripts, logs, leaked credentials
mala hooks           # hook configs: what runs, when, and how risky it is
mala plugins         # plugins, skills and MCP servers: source, permissions, known-bad patterns
mala fix             # guided remediation, always asks before changing anything
```

Output formats: human-readable (default), `--json`, and `--sarif` for CI.

## What it checks (planned)

| Category | Examples |
|---|---|
| **Traces** | Secrets (API keys, tokens, private keys) in transcripts and logs; stale session data; world-readable agent directories |
| **Hooks** | Network calls (`curl \| sh`, exfil to unknown hosts), obfuscated commands, writes outside the project, hooks from untrusted sources |
| **Plugins & skills** | Unknown or unpinned sources, prompt-injection patterns, instructions to disable safety checks, bundled binaries |
| **MCP servers** | Unpinned `npx`/`uvx` packages, typosquatted names, overly broad tool permissions, plaintext credentials in config |
| **Permissions** | Wildcard allowlists, auto-approve / "yolo" modes, disabled sandboxing |

## Supported agents (planned)

- [ ] Claude Code
- [ ] OpenAI Codex CLI
- [ ] Cursor
- [ ] Gemini CLI
- [ ] Others — contributions welcome

## Principles

- **Local only.** Nothing leaves your machine. No telemetry.
- **Read-only by default.** `mala scan` never modifies files; `mala fix` always asks first.
- **Explainable.** Every finding says what was found, where, why it matters, and how to fix it.
- **Secrets are masked** in all output.

## Contributing

Ideas, detection rules and agent support are all welcome — open an issue or PR.
