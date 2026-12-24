export type Severity = 'high' | 'medium' | 'low';

export type Category = 'hooks' | 'mcp' | 'plugins' | 'perms' | 'vulns' | 'traces';

export const SEVERITY_ORDER: Record<Severity, number> = { high: 3, medium: 2, low: 1 };

export const CATEGORIES: Category[] = ['hooks', 'mcp', 'plugins', 'perms', 'vulns', 'traces'];

/**
 * Cross-references to public taxonomies, so findings line up with other tools.
 * See src/standards.ts for the catalogs.
 */
export interface Refs {
  /** Agentic Vulnerability Enumeration, e.g. "AVE-2026-00004" (https://github.com/aveproject/ave) */
  ave?: string[];
  /** OWASP Top 10 for Agentic Applications 2026, e.g. "ASI05" */
  owaspAsi?: string[];
  /** OWASP MCP Top 10 (2025), e.g. "MCP05" */
  owaspMcp?: string[];
  /** CWE, e.g. "CWE-494" */
  cwe?: string[];
  /** MITRE ATLAS technique, e.g. "AML.T0051" */
  atlas?: string[];
  /** Vulnerability advisories, e.g. "CVE-2025-6514", "GHSA-6xpm-ggf7-wc3p" */
  advisories?: string[];
}

export interface Finding {
  /** Stable id, unique within one scan. */
  id: string;
  /** Rule id, e.g. MALAX-C001. */
  rule: string;
  severity: Severity;
  category: Category;
  /** Agent the finding belongs to, e.g. "claude-code". */
  agent: string;
  /** One-line summary. */
  title: string;
  /** Where it was found: file path, optionally with a JSON path or line. */
  location: string;
  /** Offending snippet. Secrets are always masked. */
  evidence?: string;
  /** Number of places the same issue was found (traces dedupe by secret). */
  occurrences: number;
  /** Why it matters. */
  why: string;
  /** How to fix it. */
  fix: string;
  /** Plugin that provided the rule. */
  plugin: string;
  /** Taxonomy cross-references from the rule. */
  refs: Refs;
  /**
   * Where the finding stands in the risk register (set when malax keeps state):
   * new (first seen in this scan), open, accepted (a known risk you chose to live with)
   * or ignored (a false positive). Accepted and ignored findings do not count against the score.
   */
  status?: 'new' | 'open' | 'accepted' | 'ignored';
  /** Reason given when the finding was accepted or ignored. */
  statusReason?: string;
}

export interface ScanContext {
  /** Home directory to scan (overridable for tests). */
  home: string;
  /** Project directory for project-level configs. */
  cwd: string;
}

// ---------------------------------------------------------------------------
// Targets: what agent adapters collect and rules inspect.
// ---------------------------------------------------------------------------

interface TargetBase {
  /** File the target came from, optionally with a JSON path, e.g. "~/.claude/settings.json → hooks.Stop[0]". */
  location: string;
  /** Agent that owns the target. */
  agent: string;
  /** Set when the target was installed by an agent plugin, e.g. "my-plugin@market". */
  origin?: string;
}

/** A shell command the agent runs automatically. */
export interface CommandTarget extends TargetBase {
  kind: 'command';
  command: string;
  source: 'hook' | 'mcp' | 'statusline' | 'other';
  /** Hook event name, when source is "hook". */
  event?: string;
  /** Tool-name matcher of the hook group, e.g. "Bash" or "Write|Edit". */
  matcher?: string;
}

/** An MCP server definition. */
export interface McpServerTarget extends TargetBase {
  kind: 'mcp-server';
  name: string;
  /** stdio servers */
  command?: string;
  args?: string[];
  env?: Record<string, unknown>;
  /** remote servers */
  url?: string;
  headers?: Record<string, unknown>;
  transport?: string;
}

/** A settings / config object (permissions, env, modes). */
export interface SettingsTarget extends TargetBase {
  kind: 'settings';
  data: Record<string, unknown>;
}

/** Natural-language instructions loaded into the agent: skills, slash commands, sub-agents, memory files. */
export interface InstructionTarget extends TargetBase {
  kind: 'instruction';
  name: string;
  type: 'skill' | 'command' | 'agent' | 'memory' | 'other';
  text: string;
}

/** An installed agent plugin / extension. */
export interface PluginTarget extends TargetBase {
  kind: 'plugin';
  name: string;
  version?: string;
  /** Where it was installed from, e.g. "github:owner/repo", "directory:/path", "npm:pkg". */
  source?: string;
  installPath?: string;
}

/** A versioned software package the agent runs: the agent itself, an MCP server package, an agent plugin. */
export interface PackageTarget extends TargetBase {
  kind: 'package';
  /** OSV ecosystem name, e.g. "npm", "PyPI". */
  ecosystem: string;
  name: string;
  /** Resolved version, when known. */
  version?: string;
  /** How the version was found. */
  versionSource?: 'pinned' | 'installed' | 'npx-cache' | 'manifest';
  /** What the package is to the agent. */
  role: 'agent' | 'mcp-server' | 'plugin' | 'other';
}

/** One line of a trace file (transcript, log, history). Streamed, never held in memory as a whole. */
export interface TraceLineTarget extends TargetBase {
  kind: 'trace-line';
  file: string;
  line: number;
  text: string;
  /** Where in the file the line is, for files that are not plain text, e.g. "thread_items.item_json row 42" in a SQLite database. */
  section?: string;
}

/**
 * A third-party tool that plugs into agents from the outside, such as Git AI: a black box
 * whose footprint malax can still measure. Collected by an adapter with `kind: 'tool'`.
 */
export interface ToolTarget extends TargetBase {
  kind: 'tool';
  /** e.g. "git-ai" */
  id: string;
  name: string;
  version?: string;
  homepage?: string;
  /** Where it lives, e.g. "~/.git-ai". */
  home: string;
  /** Hooks it installed into agents, per config file. */
  integrations: Array<{ agent: string; file: string; hooks: number; events: string[] }>;
  /** Lines it added to shell startup files. */
  shellRc: Array<{ file: string; line: number; text: string }>;
  /** Global git config entries that point at it. */
  gitConfig: Array<{ file: string; key: string; value: string }>;
  /** Commands it puts ahead of the system's on PATH, e.g. its own `git`. */
  shims: string[];
  /** Where it keeps data, with sizes; SQLite stores list their tables and row counts. */
  dataStores: Array<{ path: string; bytes: number; tables?: Array<{ name: string; rows: number }> }>;
  /** Its own settings, as read from its config file. */
  settings: Record<string, unknown>;
  /** The settings say telemetry is off. */
  telemetryOff?: boolean;
  /**
   * Hosts its logs show it contacting: log lines with a request to the host, lines saying
   * a request failed or went through, what the requests carried, and the event names logged.
   */
  network: Array<{ host: string; requests: number; failed: number; sent: number; carries: string[]; events: string[] }>;
  /** Its processes running now. */
  processes: Array<{ pid: number; command: string }>;
}

export type Target =
  | ToolTarget
  | CommandTarget
  | McpServerTarget
  | SettingsTarget
  | InstructionTarget
  | PluginTarget
  | PackageTarget
  | TraceLineTarget;

export type TargetKind = Target['kind'];

export type TargetOf<K extends TargetKind> = Extract<Target, { kind: K }>;

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/** What a rule returns for one match. Everything is optional and falls back to the rule's defaults. */
export interface Match {
  title?: string;
  severity?: Severity;
  evidence?: string;
  /** Overrides the target location (e.g. a JSON sub-path). */
  location?: string;
  /**
   * Dedupe key. Matches of the same rule with the same key collapse into one
   * finding with an occurrence count (e.g. the same API key in 40 transcripts).
   */
  key?: string;
  /** Overrides the rule's why / fix text for this match (e.g. advisory-specific advice). */
  why?: string;
  fix?: string;
  /** Extra taxonomy refs for this match, merged with the rule's (e.g. CVE/CWE ids from an advisory). */
  refs?: Refs;
}

export type RuleResult = boolean | Match | Match[] | null | undefined | void;

export interface Rule<K extends TargetKind = TargetKind> {
  /** Unique id. Use a prefix for your plugin, e.g. "ACME-001". */
  id: string;
  kind: K;
  severity: Severity;
  title: string;
  why: string;
  fix: string;
  /** Defaults to a category derived from the target kind. */
  category?: Category;
  /** Taxonomy cross-references (AVE, OWASP, CWE, ATLAS). */
  refs?: Refs;
  check(target: TargetOf<K>): RuleResult;
}

/** Erased rule type for collections. */
export type AnyRule = { [K in TargetKind]: Rule<K> }[TargetKind];

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

export interface AgentAdapter {
  /** e.g. "claude-code" */
  id: string;
  /** e.g. "Claude Code" */
  name: string;
  /**
   * "agent" (default) for a coding agent; "tool" for something that plugs into agents
   * from the outside (Git AI). Tools are listed apart from agents, and `owns` lets the
   * report attribute the hooks they installed.
   */
  kind?: 'agent' | 'tool';
  /** For tools: whether a hook or MCP command found in an agent's config belongs to this tool. */
  owns?(command: string): boolean;
  /** Whether the agent is installed / has config on this machine. */
  detect(ctx: ScanContext): Promise<boolean>;
  /** Collect config-level targets: commands, MCP servers, settings, instructions, plugins. */
  collect(ctx: ScanContext): Promise<Target[]>;
  /** Trace files to stream line by line (transcripts, logs, history). */
  traceFiles?(ctx: ScanContext): Promise<string[]>;
}

// ---------------------------------------------------------------------------
// Plugins
// ---------------------------------------------------------------------------

export interface MalaxPlugin {
  /** Unique plugin name, e.g. "malax-plugin-acme". */
  name: string;
  version?: string;
  rules?: AnyRule[];
  agents?: AgentAdapter[];
  /**
   * Translations, by locale. Keys: "<RULE-ID>.title", "<RULE-ID>.why", "<RULE-ID>.fix",
   * plus any keys your rules pass to tr() for dynamic titles.
   *   messages: { 'zh-CN': { 'ACME-001.title': '…' } }
   */
  messages?: Record<string, Record<string, string>>;
}

export function definePlugin(plugin: MalaxPlugin): MalaxPlugin {
  return plugin;
}

/** Helper with type inference for a single rule. */
export function defineRule<K extends TargetKind>(rule: Rule<K>): Rule<K> {
  return rule;
}
