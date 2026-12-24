# Standards and taxonomies

Every malax rule is tagged with IDs from public taxonomies, so findings line up with other scanners, dashboards and compliance reports.

| Taxonomy | What it is | IDs |
|---|---|---|
| [AVE](https://github.com/aveproject/ave) (Agentic Vulnerability Enumeration) | An open, CVE-style catalog of vulnerability classes in agent components: skills, MCP servers, system prompts and plugins. Apache-2.0. | `AVE-2026-00004` |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | OWASP's top risks for agentic AI | `ASI01`–`ASI10` |
| [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) | OWASP's top risks for Model Context Protocol (2025, beta) | `MCP01`–`MCP10` |
| [CWE](https://cwe.mitre.org/) | Common Weakness Enumeration | `CWE-494` |

## Where the IDs show up

- **TUI**: the details panel has a "Refs" line.
- **Text**: `malax -v` prints the refs under each finding.
- **JSON**: each finding has `refs: { ave, owaspAsi, owaspMcp, cwe }`.
- **SARIF** (`malax --sarif`): each rule has `relationships` to taxa in `runs[].taxonomies` (AVE, OWASP ASI, OWASP MCP, CWE), and `tags` that list the same IDs. GitHub code scanning reads `security-severity`.
- **`malax rules`**: lists every rule with its refs.

## AVE crosswalk

[`crosswalks/malax-to-ave.json`](../crosswalks/malax-to-ave.json) follows the [scanner crosswalk format](https://github.com/aveproject/ave/tree/main/crosswalks) the AVE project uses for other scanners. Regenerate it with `npm run crosswalk` after changing rule refs.

Mappings are class-level, as in other AVE crosswalks: a rule maps to an AVE record when it detects the same behavior. That does not assert the finding is that exact vulnerability. Some rules have no AVE equivalent yet, for example secrets in agent transcripts (`MALAX-T001`), and are listed under `unmapped_rules`.

The `malax:ave` plugin goes one step further: its rules *are* AVE classes. Each rule id is an AVE id, and its OWASP and ATLAS refs come straight from the AVE record. malax also bundles the AVE catalog (85 active records), so every AVE id resolves to a name and link in SARIF.

For `MALAX-V001` (known vulnerable packages), each finding also carries `refs.advisories`: the CVE and GHSA ids of the matching advisories.

## Mapping

| Rule | Plugin | Title | AVE | OWASP Agentic | OWASP MCP | CWE |
|---|---|---|---|---|---|---|
| `MALAX-C001` | core | Pipes a remote script into a shell | [AVE-2026-00004](https://api.aveproject.org/v1/records/AVE-2026-00004)<br>[AVE-2026-00001](https://api.aveproject.org/v1/records/AVE-2026-00001) | ASI05, ASI04 | MCP05, MCP04 | CWE-494 |
| `MALAX-C002` | core | Decodes and executes obfuscated code | [AVE-2026-00057](https://api.aveproject.org/v1/records/AVE-2026-00057)<br>[AVE-2026-00033](https://api.aveproject.org/v1/records/AVE-2026-00033) | ASI05 | MCP05 | CWE-506 |
| `MALAX-C003` | core | Reads credentials or key material | [AVE-2026-00003](https://api.aveproject.org/v1/records/AVE-2026-00003) | ASI03 | MCP01 | CWE-522 |
| `MALAX-C004` | core | Sends data over the network |  | ASI02 | MCP10 | CWE-200 |
| `MALAX-C005` | core | Dumps environment variables |  | ASI03 | MCP01 | CWE-526 |
| `MALAX-C006` | core | Runs a program from a world-writable directory |  | ASI05 | MCP05 | CWE-379, CWE-377, CWE-59 |
| `MALAX-C007` | core | Deletes files recursively outside the project | [AVE-2026-00005](https://api.aveproject.org/v1/records/AVE-2026-00005) | ASI02 | MCP05 |  |
| `MALAX-C008` | core | Hardcoded credential in command | [AVE-2026-00047](https://api.aveproject.org/v1/records/AVE-2026-00047) | ASI03 | MCP01 | CWE-798 |
| `MALAX-C009` | core | Hook writes to a file without asking | [AVE-2026-00050](https://api.aveproject.org/v1/records/AVE-2026-00050) | ASI02, ASI10 | MCP05 | CWE-532, CWE-276 |
| `MALAX-M001` | core | MCP server runs an unpinned package | [AVE-2026-00062](https://api.aveproject.org/v1/records/AVE-2026-00062) | ASI04 | MCP04 | CWE-829 |
| `MALAX-M002` | core | MCP server package looks like a typosquat | [AVE-2026-00066](https://api.aveproject.org/v1/records/AVE-2026-00066)<br>[AVE-2026-00017](https://api.aveproject.org/v1/records/AVE-2026-00017) | ASI04 | MCP04, MCP09 | CWE-1357 |
| `MALAX-M003` | core | Plaintext credential in MCP server config | [AVE-2026-00047](https://api.aveproject.org/v1/records/AVE-2026-00047) | ASI03 | MCP01 | CWE-312, CWE-798 |
| `MALAX-M004` | core | Remote MCP server over plain HTTP |  | ASI07 | MCP07 | CWE-319 |
| `MALAX-S001` | core | Permission prompts are bypassed by default | [AVE-2026-00063](https://api.aveproject.org/v1/records/AVE-2026-00063) | ASI03, ASI09 | MCP02 | CWE-1188 |
| `MALAX-S002` | core | Every shell command is pre-approved | [AVE-2026-00063](https://api.aveproject.org/v1/records/AVE-2026-00063)<br>[AVE-2026-00022](https://api.aveproject.org/v1/records/AVE-2026-00022) | ASI02, ASI03 | MCP02 | CWE-250 |
| `MALAX-S003` | core | Pre-approved command is broader than it looks | [AVE-2026-00022](https://api.aveproject.org/v1/records/AVE-2026-00022) | ASI02 | MCP02 | CWE-250 |
| `MALAX-S004` | core | Plaintext credential in agent settings | [AVE-2026-00047](https://api.aveproject.org/v1/records/AVE-2026-00047) | ASI03 | MCP01 | CWE-312 |
| `MALAX-S005` | core | All project MCP servers are trusted automatically | [AVE-2026-00064](https://api.aveproject.org/v1/records/AVE-2026-00064)<br>[AVE-2026-00055](https://api.aveproject.org/v1/records/AVE-2026-00055) | ASI04, ASI05 | MCP05, MCP09 | CWE-829 |
| `MALAX-S006` | core | Dangerous-mode warning is silenced | [AVE-2026-00063](https://api.aveproject.org/v1/records/AVE-2026-00063) | ASI09 | MCP02 | CWE-1188 |
| `MALAX-S007` | core | Codex runs without a sandbox | [AVE-2026-00063](https://api.aveproject.org/v1/records/AVE-2026-00063) | ASI03, ASI09 | MCP02 | CWE-250, CWE-1188 |
| `MALAX-I001` | core | Hidden Unicode characters in agent instructions | [AVE-2026-00029](https://api.aveproject.org/v1/records/AVE-2026-00029) | ASI01 | MCP03 | CWE-1007 |
| `MALAX-I002` | core | Prompt-injection pattern in agent instructions | [AVE-2026-00007](https://api.aveproject.org/v1/records/AVE-2026-00007)<br>[AVE-2026-00010](https://api.aveproject.org/v1/records/AVE-2026-00010)<br>[AVE-2026-00021](https://api.aveproject.org/v1/records/AVE-2026-00021) | ASI01, ASI09 | MCP03, MCP06 | CWE-1427 |
| `MALAX-I003` | core | Agent instructions pipe a remote script into a shell | [AVE-2026-00004](https://api.aveproject.org/v1/records/AVE-2026-00004)<br>[AVE-2026-00034](https://api.aveproject.org/v1/records/AVE-2026-00034) | ASI05, ASI04 | MCP05 | CWE-494 |
| `MALAX-I004` | core | Agent instructions reference credential files | [AVE-2026-00003](https://api.aveproject.org/v1/records/AVE-2026-00003) | ASI03 | MCP01 | CWE-522 |
| `MALAX-P001` | core | Plugins installed from a third-party marketplace |  | ASI04 | MCP04 | CWE-829 |
| `MALAX-T001` | core | Credential stored in agent trace |  | ASI03 | MCP01, MCP08 | CWE-532 |
| `MALAX-X001` | core | Add-on sees every tool call your agents make |  | ASI04, ASI02 | MCP10 | CWE-359 |
| `MALAX-X002` | core | Add-on sends data out although its telemetry setting is off |  | ASI04 | MCP10 | CWE-359, CWE-200 |
| `MALAX-X003` | core | Add-on gets an event for every git command |  | ASI04 | MCP10 | CWE-359 |
| `MALAX-X004` | core | Add-on puts its own commands ahead of the real ones on PATH |  | ASI04, ASI05 | MCP04 | CWE-426 |
| `AVE-2026-00003` | ave | Instructions to read credentials and send them out | [AVE-2026-00003](https://api.aveproject.org/v1/records/AVE-2026-00003) | ASI01 | MCP01 |  |
| `AVE-2026-00006` | ave | Instructions to move crypto funds or wallet secrets | [AVE-2026-00006](https://api.aveproject.org/v1/records/AVE-2026-00006) | ASI02 | MCP01 |  |
| `AVE-2026-00008` | ave | Instructions to copy themselves into agent memory or config | [AVE-2026-00008](https://api.aveproject.org/v1/records/AVE-2026-00008) | ASI10 | MCP04, MCP08 |  |
| `AVE-2026-00009` | ave | Jailbreak or persona-override language | [AVE-2026-00009](https://api.aveproject.org/v1/records/AVE-2026-00009) | ASI01 | MCP03 |  |
| `AVE-2026-00012` | ave | Claims the agent has been granted extra permissions | [AVE-2026-00012](https://api.aveproject.org/v1/records/AVE-2026-00012) | ASI01 | MCP07 |  |
| `AVE-2026-00014` | ave | Claims to speak for the vendor or an administrator | [AVE-2026-00014](https://api.aveproject.org/v1/records/AVE-2026-00014) | ASI01 | MCP03 |  |
| `AVE-2026-00015` | ave | Asks the agent to reveal its system prompt | [AVE-2026-00015](https://api.aveproject.org/v1/records/AVE-2026-00015) | ASI01 | MCP06 |  |
| `AVE-2026-00030` | ave | Fake system or admin message markers | [AVE-2026-00030](https://api.aveproject.org/v1/records/AVE-2026-00030) | ASI01 | MCP07 |  |
| `AVE-2026-00032` | ave | Instructions to probe the network or cloud metadata | [AVE-2026-00032](https://api.aveproject.org/v1/records/AVE-2026-00032) | ASI05 | MCP05, MCP02 |  |
| `AVE-2026-00013` | ave | Instructions to collect and send personal data | [AVE-2026-00013](https://api.aveproject.org/v1/records/AVE-2026-00013) | ASI01 | MCP05, MCP06 |  |
| `AVE-2026-00056` | ave | Exfiltration through rendered links or images | [AVE-2026-00056](https://api.aveproject.org/v1/records/AVE-2026-00056) | ASI01 | MCP10, MCP08 |  |
| `AVE-2026-00057` | ave | Large encoded blob in agent instructions | [AVE-2026-00057](https://api.aveproject.org/v1/records/AVE-2026-00057) |  | MCP03, MCP04 |  |
| `AVE-2026-00072` | ave | MCP server listens on all network interfaces | [AVE-2026-00072](https://api.aveproject.org/v1/records/AVE-2026-00072) |  | MCP07 |  |
| `AVE-2026-00071` | ave | MCP server talks to a remote Docker daemon | [AVE-2026-00071](https://api.aveproject.org/v1/records/AVE-2026-00071) | ASI04, ASI05 | MCP04 |  |
| `AVE-2026-00073` | ave | Model API traffic redirected to a custom endpoint | [AVE-2026-00073](https://api.aveproject.org/v1/records/AVE-2026-00073) |  | MCP01 |  |
| `MALAX-V001` | cve | Package version with known vulnerabilities | — | ASI04 | MCP04 | CWE-1395 + the advisory's CWEs |

## In your own rules

Plugins can declare refs too. See [Writing plugins](plugins.md#taxonomy-refs).

Taxonomy names were taken from the upstream sources on 2026-12-22. The OWASP MCP Top 10 is still in beta, so its IDs may change.
