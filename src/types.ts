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
  /** Rule id, e.g. MALA-C001. */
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

export type Target =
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

export interface MalaPlugin {
  /** Unique plugin name, e.g. "mala-plugin-acme". */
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

export function definePlugin(plugin: MalaPlugin): MalaPlugin {
  return plugin;
}

/** Helper with type inference for a single rule. */
export function defineRule<K extends TargetKind>(rule: Rule<K>): Rule<K> {
  return rule;
}
