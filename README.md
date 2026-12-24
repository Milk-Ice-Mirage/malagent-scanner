<div align="center">

<img src="docs/assets/malax.svg" alt="Malax, the angry chili pepper" width="292">

# malax

**A security checkup for your AI agents.**<br>
<sub><b>mal</b>icious <b>a</b>gent <b>x</b>-ray</sub>

Scan agent traces, risky plugins, MCP servers, hooks and known CVEs, before they bite.

[![CI](https://github.com/Milk-Ice-Mirage/malax/actions/workflows/ci.yml/badge.svg)](https://github.com/Milk-Ice-Mirage/malax/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/malax?color=cb3837&label=npm%20malax)](https://www.npmjs.com/package/malax)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%E2%89%A522.15-339933)](#quick-start)
[![GitHub stars](https://img.shields.io/github/stars/Milk-Ice-Mirage/malax?style=social)](https://github.com/Milk-Ice-Mirage/malax)

**[Website](https://milk-ice-mirage.github.io/malax/)** · [Docs](#docs) · [简体中文](#简体中文)

<br>

<img src="docs/assets/dashboard.png" alt="malax scan result: a score gauge, a card per category, the hooks by who installed them, and the findings list with details" width="860">

</div>

AI agents run shell commands, read your files, and load third-party plugins, skills, MCP servers and hooks. They also leave transcripts full of keys behind. **malax** (*mal*icious *a*gent *x*-ray) checks all of it in one command and tells you what to fix first.

## Quick Start

Node.js 22.15 or later:

```bash
npx malax             # full checkup of this machine
npx malax --demo      # try it on a fake, deliberately misconfigured agent
npm install -g malax  # or install the `malax` command
```

You get a score from 0 to 100, a card per category, and every finding with where it is, why it matters and how to fix it. Hover, click and scroll with the mouse. Every scan also writes an HTML report (press `o`).

## What It Checks

| | |
|---|---|
| 🪝 **Hooks** | remote scripts piped to a shell, data sent out, credential reads, obfuscation, persistence |
| 🔌 **MCP servers** | unpinned or typosquatted packages, plaintext credentials, plain HTTP, open interfaces |
| 🧠 **Plugins & skills** | prompt injection, hidden Unicode, fake permission grants, self-replication into `CLAUDE.md` |
| 🔓 **Permissions** | bypassed prompts, wildcard allowlists, disabled sandboxes, redirected API endpoints |
| 🛡️ **Known CVEs** | agents, MCP packages and plugins against OSV and GitHub advisories, offline |
| 🔍 **Agent traces** | API keys, tokens and private keys in transcripts, logs and SQLite databases |

Plus an **inventory** (`malax report`) of every hook, what it receives and what it does, compiled black boxes and who signed them, and add-ons such as Git AI; a **risk register** to accept or ignore findings with a reason; and **incremental** trace scans. Findings map to [AVE](https://github.com/aveproject/ave), OWASP and CWE; `--sarif` plugs into GitHub code scanning.

Claude Code and OpenAI Codex are supported today; Cursor and Gemini CLI are next.

<div align="center">
<img src="docs/assets/report.png" alt="The HTML report: score and counts, who installed your hooks, findings grouped by rule with a severity filter" width="680">
</div>

## Let Your Agent Fix It

The [`malax` skill](skills/malax/SKILL.md) teaches Claude Code or Codex to run the checkup, read the report and fix what it finds with you, asking before every change and scanning again at the end.

Paste this into Claude Code or Codex:

```text
Read https://raw.githubusercontent.com/Milk-Ice-Mirage/malax/main/skills/malax/SKILL.md and follow it: check my agent setup with malax (npx malax), then fix what it finds together with me.
```

## Meet Malax

<div align="center">
<img src="docs/assets/malax-moods.svg" alt="Malax's four moods: angry, scan, busy and rest" width="760">
</div>

A short-tempered little chili who scans your configs, sweats through your transcripts, and steams whenever it finds something.

## Privacy

Scans are offline and read-only, secrets are always masked, and there is no telemetry. Only `malax update-db` goes online, to fetch advisories. malax writes only its own state, under `~/.local/state/malax` (`--no-state` turns it off).

## Docs

- **[Using malax](docs/usage.md)**: commands and options, CI, the inventory report, the risk register, incremental scans
- **[What malax checks](docs/checks.md)**: every rule, what it reads for each agent, how it works, privacy
- **[Plugins](docs/plugins.md)**: JSON rule packs, JS plugins, new agents and add-ons
- **[Standards](docs/standards.md)**: AVE, OWASP Agentic and MCP Top 10, CWE mappings
- **[Contributing](CONTRIBUTING.md)** · **[Security](SECURITY.md)**

## Roadmap

- [x] **v0.1**: Claude Code adapter · 40 rules · interactive TUI, text, JSON and SARIF output · plugin system (JSON rule packs and JS plugins) · built-in `malax:ave` and `malax:cve` · AVE, OWASP and CWE mappings · English and 简体中文
- [x] Published to npm as `malax`
- [x] **v0.2**: OpenAI Codex adapter · SQLite and compressed transcripts · env-style credential detection
- [x] Risk register (accept, ignore, reopen, resolved) and incremental trace scans by SHA-256
- [x] `malax report` inventory: hooks and what they do, scripts read one level deep, signed black boxes, add-ons (Git AI)
- [ ] Cursor and Gemini CLI adapters
- [ ] **v0.3**: Deeper plugin and skill analysis; `malax explain <id>`
- [ ] **v0.4**: `malax fix` guided remediation
- [ ] Community rule packs, a GitHub Action, an upstream AVE crosswalk

## License

[MIT](LICENSE) © Milk-Ice-Mirage. The bundled AVE catalog and advisory data keep their own licenses; see [NOTICE](NOTICE).

---

## 简体中文

**malax（*mal*icious *a*gent *x*-ray）是给 AI Agent 做的「麻辣体检」🌶️。**

Agent 会执行命令、读写文件，加载第三方插件、技能、MCP 服务和 hooks，还会在本地留下满是密钥的对话记录。malax 一条命令全部检查，告诉你先修什么：

```bash
npx malax               # 体检（系统语言为中文时自动显示中文）
npx malax --demo        # 用内置的演示 Agent 体验
npm install -g malax    # 安装 malax 命令
```

- **检查内容**：hooks、MCP 服务、插件和技能、权限设置、已知漏洞（CVE）、对话记录和日志里的密钥；
- **体检结果**：0–100 的总分、每个类别的得分卡片、问题列表和详情，支持鼠标点击；每次还会生成网页报告（按 `o` 打开）；
- **接入清单**：`malax report` 列出每个 hook 收到什么、做了什么，编译程序的签名方，以及 Git AI 这类附加工具的完整足迹；
- **风险管理**：`malax accept` / `malax ignore` 带理由接受风险或标记误报，扫描记录增量更新；
- **让 Agent 帮你修**：把这段话粘贴给 Claude Code 或 Codex：「阅读 https://raw.githubusercontent.com/Milk-Ice-Mirage/malax/main/skills/malax/SKILL.md 并按里面的步骤做：用 malax（npx malax）检查我的 Agent 配置，然后和我一起修复发现的问题。」；
- **隐私**：扫描全程离线、只读，密钥一律打码，没有遥测；只有 `malax update-db` 会联网。

详细说明见[主页](https://milk-ice-mirage.github.io/malax/)和上面的 [Docs](#docs)。欢迎通过 Issue 提建议、反馈误报或贡献规则和翻译。

<div align="center">

Made with 🌶️ by [Milk-Ice-Mirage](https://github.com/Milk-Ice-Mirage)

</div>
