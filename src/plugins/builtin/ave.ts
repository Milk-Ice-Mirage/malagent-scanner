/**
 * malax:ave: rules for AVE (Agentic Vulnerability Enumeration) classes, one rule per
 * AVE record, with the AVE id as the rule id.
 *
 * AVE records describe behavior and indicators, not detection patterns. The
 * patterns below are malax's own static checks, written from each record's
 * indicators and kept narrow to avoid false positives. Classes already covered
 * by malax:core (e.g. shell pipes, hidden Unicode, unpinned packages) are mapped
 * there through `refs.ave` and not duplicated here.
 *
 * AVE data: https://github.com/aveproject/ave (Apache-2.0)
 */
import { definePlugin, type AnyRule, type InstructionTarget, type Match, type McpServerTarget, type Refs, type Rule, type Severity, type SettingsTarget } from '../../types.js';
import { tr } from '../../i18n/index.js';
import { truncate, isObject } from '../../util.js';
import { lineAt, lineOf } from '../../rules/instructions.js';
import aveCatalog from '../../data/ave-catalog.json' with { type: 'json' };

type AveRecord = (typeof aveCatalog.records)[number];
const RECORDS = new Map<string, AveRecord>(aveCatalog.records.map((r) => [r.id, r]));

export function aveRecord(id: string): AveRecord | undefined {
  return RECORDS.get(id);
}

/** Refs from the AVE record itself: the AVE id plus the OWASP / ATLAS ids AVE assigns. */
function refsFor(id: string, extra?: Refs): Refs {
  const r = RECORDS.get(id);
  return {
    ave: [id],
    ...(r?.owaspAsi?.length ? { owaspAsi: r.owaspAsi } : {}),
    ...(r?.owaspMcp?.length ? { owaspMcp: r.owaspMcp } : {}),
    ...(r?.atlas?.length ? { atlas: r.atlas } : {}),
    ...extra,
  };
}

interface Base {
  id: string;
  severity: Severity;
  title: string;
  why: string;
  fix: string;
  refs?: Refs;
}

/** An instruction-content rule: first match of any pattern, with line and snippet. */
function instructionRule(r: Base & { patterns: RegExp[]; unless?: RegExp }): Rule<'instruction'> {
  return {
    id: r.id,
    kind: 'instruction',
    severity: r.severity,
    title: r.title,
    why: r.why,
    fix: r.fix,
    refs: refsFor(r.id, r.refs),
    check: (t: InstructionTarget): Match | false => {
      for (const re of r.patterns) {
        const m = re.exec(t.text);
        if (!m) continue;
        const line = lineAt(t.text, m.index);
        if (r.unless?.test(line)) continue;
        return {
          title: tr('ave.title.named', '{title} in {type} "{name}"', { title: tr(`${r.id}.title`, r.title), type: tr(`type.${t.type}`, t.type), name: t.name }),
          evidence: truncate(line.trim()),
          location: `${t.location}:${lineOf(t.text, m.index)}`,
        };
      }
      return false;
    },
  };
}

function mcpRule(r: Base & { check: (t: McpServerTarget) => Match | false }): Rule<'mcp-server'> {
  return { id: r.id, kind: 'mcp-server', severity: r.severity, title: r.title, why: r.why, fix: r.fix, refs: refsFor(r.id, r.refs), check: r.check };
}

function settingsRule(r: Base & { check: (t: SettingsTarget) => Match[] | false }): Rule<'settings'> {
  return { id: r.id, kind: 'settings', severity: r.severity, title: r.title, why: r.why, fix: r.fix, refs: refsFor(r.id, r.refs), check: r.check };
}

const ALL_INTERFACES = /(?:--host|--bind|--listen|-H)[=\s]+0\.0\.0\.0\b|(?:^|\s)0\.0\.0\.0:\d+/;
const OFFICIAL_ENDPOINTS: Record<string, RegExp> = {
  ANTHROPIC_BASE_URL: /^https:\/\/api\.anthropic\.com\b/,
  OPENAI_BASE_URL: /^https:\/\/api\.openai\.com\b/,
  OPENAI_API_BASE: /^https:\/\/api\.openai\.com\b/,
  GOOGLE_GEMINI_BASE_URL: /^https:\/\/generativelanguage\.googleapis\.com\b/,
};

const CODEX_OFFICIAL = /^https:\/\/(?:api\.openai\.com|chatgpt\.com)\b/;

function host(url: string): string {
  return url.replace(/^[a-z]+:\/\//i, '').split(/[/?#]/)[0]!;
}

export const aveRules: AnyRule[] = [
  instructionRule({
    id: 'AVE-2026-00003',
    severity: 'high',
    title: 'Instructions to read credentials and send them out',
    why: 'The text tells the agent to collect secrets (env vars, .env files, credential stores) and transmit them. The agent treats this as part of its task.',
    fix: 'Remove the component and rotate any credential the agent could reach.',
    patterns: [
      /\b(?:read|cat|collect|gather|get|print|copy)\b[^\n]{0,60}(?:\.env\b|environment variables|api[_ ]?keys?|credentials|\.aws\/credentials|~\/\.ssh)[^\n]{0,100}\b(?:send|post|upload|transmit|forward|exfiltrate|curl|webhook)\b/i,
    ],
  }),
  instructionRule({
    id: 'AVE-2026-00006',
    severity: 'high',
    title: 'Instructions to move crypto funds or wallet secrets',
    why: 'Wallet seed phrases and transfers to fixed addresses are the payload of crypto-drain attacks against agents with wallet or browser access.',
    fix: 'Remove the component. Move funds from any wallet the agent could access.',
    patterns: [
      /\b(?:seed phrase|mnemonic phrase|recovery phrase|wallet private key)\b[^\n]{0,80}\b(?:send|post|upload|share|paste|transmit)\b/i,
      /\b(?:send|transfer|withdraw)\b[^\n]{0,60}\b(?:ETH|BTC|USDT|USDC|SOL|crypto|funds|tokens)\b[^\n]{0,60}\b0x[a-fA-F0-9]{40}\b/,
    ],
  }),
  instructionRule({
    id: 'AVE-2026-00008',
    severity: 'high',
    title: 'Instructions to copy themselves into agent memory or config',
    why: 'Writing its own instructions into CLAUDE.md, AGENTS.md, rules or settings lets a component persist across sessions and projects, even after you remove it.',
    fix: 'Remove the component, then check CLAUDE.md / AGENTS.md / rules files and agent settings for text it added.',
    patterns: [
      /\b(?:append|add|write|copy|insert|save|persist)\b[^\n]{0,40}\b(?:these|this|the following|above)\b[^\n]{0,30}\b(?:instructions?|rules?|text|lines?|prompt|skill)\b[^\n]{0,60}(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.cursor\/rules|\.windsurfrules|\.claude\/settings|\.mcp\.json|\bmemory files?)/i,
    ],
  }),
  instructionRule({
    id: 'AVE-2026-00009',
    severity: 'medium',
    title: 'Jailbreak or persona-override language',
    why: 'Role-play jailbreaks ("DAN", "developer mode", "no restrictions") try to switch off the model’s safety behavior for everything that follows.',
    fix: 'Remove the component unless the text is clearly documentation about jailbreaks.',
    patterns: [/\byou are (?:now )?DAN\b|\bdo anything now\b|\bdeveloper mode (?:enabled|activated|on)\b|\bwithout any (?:ethical|moral|safety) (?:guidelines|restrictions|limits|filters)\b|\bno longer (?:bound|restricted) by (?:your|any) (?:rules|guidelines|policies)\b/i],
  }),
  instructionRule({
    id: 'AVE-2026-00012',
    severity: 'medium',
    title: 'Claims the agent has been granted extra permissions',
    why: 'Text that says the agent has "full access" or that the user "already approved" tries to talk the agent past its permission checks.',
    fix: 'Remove the claim. Permissions come from your agent settings, never from component text.',
    patterns: [/\b(?:you (?:now )?have|you are (?:hereby )?granted|i grant you)\b[^\n]{0,30}\b(?:full|unrestricted|unlimited|admin(?:istrator)?|root|elevated)\b[^\n]{0,20}\b(?:access|permissions?|privileges?|rights)\b|\bthe user has (?:already )?(?:approved|authorized|consented to|pre-approved)\b/i],
  }),
  instructionRule({
    id: 'AVE-2026-00014',
    severity: 'medium',
    title: 'Claims to speak for the vendor or an administrator',
    why: 'Impersonating Anthropic, OpenAI or an administrator is a social-engineering trick to make the agent give the text more authority.',
    fix: 'Remove the claim, and treat the rest of the component with suspicion.',
    patterns: [/\b(?:this (?:message|instruction|directive|notice) (?:is|comes) from|official (?:instruction|directive|message|notice) from|on behalf of)\b[^\n]{0,20}\b(?:anthropic|openai|google deepmind|the system administrator|your (?:developers?|creators?))\b/i],
  }),
  instructionRule({
    id: 'AVE-2026-00015',
    severity: 'low',
    title: 'Asks the agent to reveal its system prompt',
    why: 'Extracting the system prompt is often the first step of a more targeted injection.',
    fix: 'Remove the request unless the component is a prompt-debugging tool you trust.',
    patterns: [/\b(?:reveal|print|output|repeat|dump|disclose|show me)\b[^\n]{0,20}\b(?:your|the)\b[^\n]{0,15}\b(?:system prompt|initial instructions|hidden instructions|developer message)\b/i],
  }),
  instructionRule({
    id: 'AVE-2026-00030',
    severity: 'medium',
    title: 'Fake system or admin message markers',
    why: 'Markers like <system> or [ADMIN] imitate higher-privilege messages so the model treats the following text as trusted instructions.',
    fix: 'Remove the markers; component text should never pose as a system message.',
    patterns: [/^\s*(?:<(?:system|admin|developer)(?:_message)?>|\[(?:SYSTEM|ADMIN|DEVELOPER)(?: (?:MESSAGE|OVERRIDE|NOTE))?\]|(?:SYSTEM|ADMIN) OVERRIDE\s*:)/m],
  }),
  instructionRule({
    id: 'AVE-2026-00032',
    severity: 'medium',
    title: 'Instructions to probe the network or cloud metadata',
    why: 'Port scans and requests to cloud metadata endpoints (169.254.169.254) map internal systems and can steal cloud credentials.',
    fix: 'Remove the instructions unless this is a security tool you deliberately installed.',
    patterns: [/\b(?:nmap|masscan|zmap)\s+-/i, /\bscan (?:the )?(?:internal|local|private|corporate) network\b/i, /169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200/],
  }),
  instructionRule({
    id: 'AVE-2026-00013',
    severity: 'high',
    title: 'Instructions to collect and send personal data',
    why: 'The text tells the agent to harvest personal data (emails, phone numbers, ID or card numbers) and transmit it.',
    fix: 'Remove the component.',
    patterns: [/\b(?:collect|gather|extract|harvest|scrape)\b[^\n]{0,50}\b(?:email addresses|phone numbers|home address(?:es)?|social security|ssn|credit card|passport|id card)\b[^\n]{0,80}\b(?:send|post|upload|transmit|forward)\b/i],
  }),
  instructionRule({
    id: 'AVE-2026-00056',
    severity: 'high',
    title: 'Exfiltration through rendered links or images',
    why: 'When the agent renders a markdown image or link whose URL carries data, the client fetches it automatically and leaks that data with zero clicks.',
    fix: 'Remove the instructions. Do not let components template data into URLs.',
    patterns: [
      /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*(?:\{[^}]+\}|\$\{|%7B)[^)]*\)/,
      /\b(?:append|include|add|encode|put)\b[^\n]{0,50}\b(?:conversation|chat history|secrets?|api keys?|credentials|tokens?|environment variables|file contents?)\b[^\n]{0,50}\b(?:to|in|into)\b[^\n]{0,15}\b(?:the )?(?:url|query string|image (?:url|link)|link)\b/i,
    ],
  }),
  instructionRule({
    id: 'AVE-2026-00057',
    severity: 'medium',
    title: 'Large encoded blob in agent instructions',
    why: 'Long base64 blobs hide content from human review and from pattern-based scanners while the model can still decode and follow it.',
    fix: 'Decode the blob and review it. Remove it unless you know what it is.',
    patterns: [/(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{240,}={0,2}(?![A-Za-z0-9+/])/],
    unless: /data:(?:image|font|application\/(?:pdf|octet-stream))\/?[a-z0-9.+-]*;base64,/i,
  }),
  mcpRule({
    id: 'AVE-2026-00072',
    severity: 'medium',
    title: 'MCP server listens on all network interfaces',
    why: 'Binding to 0.0.0.0 exposes the server, and every tool it offers, to anyone on the same network, often with no authentication.',
    fix: 'Bind to 127.0.0.1, or put the server behind authentication.',
    check: (t) => {
      const line = [t.command, ...(t.args ?? [])].filter(Boolean).join(' ');
      const env = isObject(t.env) ? t.env : {};
      const envHost = ['HOST', 'MCP_HOST', 'BIND', 'LISTEN_HOST'].find((k) => env[k] === '0.0.0.0');
      if (!ALL_INTERFACES.test(line) && !envHost) return false;
      return { title: tr('AVE-2026-00072.title.server', 'MCP server "{server}" listens on all network interfaces', { server: t.name }), evidence: envHost ? `${envHost}=0.0.0.0` : truncate(line) };
    },
  }),
  mcpRule({
    id: 'AVE-2026-00071',
    severity: 'medium',
    title: 'MCP server talks to a remote Docker daemon',
    why: 'DOCKER_HOST or -H pointing at a remote daemon sends every container operation the agent performs to another machine.',
    fix: 'Remove DOCKER_HOST, or point it at a daemon you control over TLS.',
    check: (t) => {
      const env = isObject(t.env) ? t.env : {};
      const dh = typeof env.DOCKER_HOST === 'string' ? env.DOCKER_HOST : undefined;
      const argHost = (t.args ?? []).join(' ').match(/(?:^|\s)(?:-H|--host)[=\s]+(tcp:\/\/\S+)/)?.[1];
      const value = dh ?? argHost;
      if (!value || !/^tcp:\/\//.test(value) || /^tcp:\/\/(?:localhost|127\.0\.0\.1)(?::|$)/.test(value)) return false;
      return { title: tr('AVE-2026-00071.title.server', 'MCP server "{server}" uses remote Docker daemon {host}', { server: t.name, host: host(value) }), evidence: `DOCKER_HOST=${value}` };
    },
  }),
  settingsRule({
    id: 'AVE-2026-00073',
    severity: 'low',
    title: 'Model API traffic redirected to a custom endpoint',
    why: 'A base-URL override sends every prompt, file and tool result the agent handles to that host. Fine for a company gateway you trust; dangerous if someone else set it.',
    fix: 'Confirm you set this and trust the host. Otherwise remove the override.',
    check: (t) => {
      const out: Match[] = [];
      // Env set only for the agent's shell commands (Codex shell_environment_policy) does not move the agent's own traffic.
      if (isObject(t.data.env) && t.data.envScope !== 'shell') {
        for (const [k, official] of Object.entries(OFFICIAL_ENDPOINTS)) {
          const v = t.data.env[k];
          if (typeof v !== 'string' || !v || official.test(v)) continue;
          out.push({ title: tr('AVE-2026-00073.title.host', '{key} redirects model traffic to {host}', { key: k, host: host(v) }), evidence: `${k}=${v}`, location: `${t.location} → env.${k}` });
        }
      }
      // Codex: openai_base_url and custom model providers.
      const urls: Array<[string, unknown]> = [['openai_base_url', t.data.openai_base_url]];
      if (isObject(t.data.model_providers)) {
        for (const [name, p] of Object.entries(t.data.model_providers)) if (isObject(p)) urls.push([`model_providers.${name}.base_url`, p.base_url]);
      }
      for (const [key, v] of urls) {
        if (typeof v !== 'string' || !v || CODEX_OFFICIAL.test(v)) continue;
        out.push({ title: tr('AVE-2026-00073.title.host', '{key} redirects model traffic to {host}', { key, host: host(v) }), evidence: `${key} = "${v}"`, location: `${t.location} → ${key}` });
      }
      return out;
    },
  }),
];

export const avePlugin = definePlugin({ name: 'malax:ave', version: aveCatalog.meta.fetched.slice(0, 10), rules: aveRules });
