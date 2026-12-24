import type { Refs } from './types.js';
import aveCatalog from './data/ave-catalog.json' with { type: 'json' };

/**
 * Public taxonomies malax maps its rules to.
 * Names are copied from the upstream sources (checked 2026-12-22).
 */

export interface Taxonomy {
  /** SARIF taxonomy name. */
  name: string;
  organization: string;
  version?: string;
  informationUri: string;
  /** Builds a link for one entry, when the source has stable per-entry URLs. */
  entryUri?: (id: string) => string;
  /** Known entry names, for display and SARIF taxa. */
  names: Record<string, string>;
}

/** https://genai.owasp.org/top-10-for-agentic-applications-2026/ */
export const OWASP_ASI: Taxonomy = {
  name: 'OWASP Top 10 for Agentic Applications',
  organization: 'OWASP GenAI Security Project',
  version: '2026',
  informationUri: 'https://genai.owasp.org/top-10-for-agentic-applications-2026/',
  names: {
    ASI01: 'Agent Goal Hijack',
    ASI02: 'Tool Misuse and Exploitation',
    ASI03: 'Identity and Privilege Abuse',
    ASI04: 'Agentic Supply Chain Vulnerabilities',
    ASI05: 'Unexpected Code Execution (RCE)',
    ASI06: 'Memory & Context Poisoning',
    ASI07: 'Insecure Inter-Agent Communication',
    ASI08: 'Cascading Failures',
    ASI09: 'Human-Agent Trust Exploitation',
    ASI10: 'Rogue Agents',
  },
};

/** https://owasp.org/www-project-mcp-top-10/ */
export const OWASP_MCP: Taxonomy = {
  name: 'OWASP MCP Top 10',
  organization: 'OWASP',
  version: '2025',
  informationUri: 'https://owasp.org/www-project-mcp-top-10/',
  names: {
    MCP01: 'Token Mismanagement & Secret Exposure',
    MCP02: 'Privilege Escalation via Scope Creep',
    MCP03: 'Tool Poisoning',
    MCP04: 'Software Supply Chain Attacks & Dependency Tampering',
    MCP05: 'Command Injection & Execution',
    MCP06: 'Prompt Injection via Contextual Payloads',
    MCP07: 'Insufficient Authentication & Authorization',
    MCP08: 'Lack of Audit and Telemetry',
    MCP09: 'Shadow MCP Servers',
    MCP10: 'Context Injection & Over-Sharing',
  },
};

/** https://github.com/aveproject/ave (Apache-2.0). Names come from the bundled catalog (src/data/ave-catalog.json). */
export const AVE: Taxonomy = {
  name: 'AVE',
  organization: 'AVE Project (Agentic Vulnerability Enumeration)',
  version: '2.0.0',
  informationUri: 'https://github.com/aveproject/ave',
  entryUri: (id) => `https://api.aveproject.org/v1/records/${id}`,
  names: Object.fromEntries(aveCatalog.records.map((r) => [r.id, r.title])),
};

/** https://cwe.mitre.org/ — only the entries malax maps to. */
export const CWE: Taxonomy = {
  name: 'CWE',
  organization: 'MITRE',
  informationUri: 'https://cwe.mitre.org/',
  entryUri: (id) => `https://cwe.mitre.org/data/definitions/${id.replace('CWE-', '')}.html`,
  names: {
    'CWE-200': 'Exposure of Sensitive Information to an Unauthorized Actor',
    'CWE-250': 'Execution with Unnecessary Privileges',
    'CWE-59': "Improper Link Resolution Before File Access ('Link Following')",
    'CWE-276': 'Incorrect Default Permissions',
    'CWE-312': 'Cleartext Storage of Sensitive Information',
    'CWE-319': 'Cleartext Transmission of Sensitive Information',
    'CWE-359': 'Exposure of Private Personal Information to an Unauthorized Actor',
    'CWE-377': 'Insecure Temporary File',
    'CWE-379': 'Creation of Temporary File in Directory with Insecure Permissions',
    'CWE-426': 'Untrusted Search Path',
    'CWE-494': 'Download of Code Without Integrity Check',
    'CWE-506': 'Embedded Malicious Code',
    'CWE-522': 'Insufficiently Protected Credentials',
    'CWE-526': 'Cleartext Storage of Sensitive Information in an Environment Variable',
    'CWE-532': 'Insertion of Sensitive Information into Log File',
    'CWE-798': 'Use of Hard-coded Credentials',
    'CWE-829': 'Inclusion of Functionality from Untrusted Control Sphere',
    'CWE-1007': 'Insufficient Visual Distinction of Homoglyphs Presented to User',
    'CWE-1188': 'Initialization of a Resource with an Insecure Default',
    'CWE-1357': 'Reliance on Insufficiently Trustworthy Component',
    'CWE-1395': 'Dependency on Vulnerable Third-Party Component',
    'CWE-1427': 'Improper Neutralization of Input Used for LLM Prompting',
  },
};

export const TAXONOMIES: Array<{ key: keyof Refs; taxonomy: Taxonomy }> = [
  { key: 'ave', taxonomy: AVE },
  { key: 'owaspAsi', taxonomy: OWASP_ASI },
  { key: 'owaspMcp', taxonomy: OWASP_MCP },
  { key: 'cwe', taxonomy: CWE },
];

/** Flat list of ids for display, e.g. ["AVE-2026-00004", "ASI05", "MCP05", "CWE-494"]. */
export function refIds(refs: Refs | undefined): string[] {
  if (!refs) return [];
  return [...(refs.ave ?? []), ...(refs.owaspAsi ?? []), ...(refs.owaspMcp ?? []), ...(refs.cwe ?? []), ...(refs.atlas ?? []), ...(refs.advisories ?? [])];
}
