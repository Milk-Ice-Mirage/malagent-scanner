import { tr } from '../i18n/index.js';

export interface SecretPattern {
  id: string;
  name: string;
  regex: RegExp;
}

/**
 * High-confidence credential formats only. Generic "password=..." heuristics
 * are deliberately left out: false positives are bugs.
 */
export const SECRET_PATTERNS: SecretPattern[] = [
  { id: 'anthropic', name: 'Anthropic API key', regex: /sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}/g },
  { id: 'openai', name: 'OpenAI API key', regex: /sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g },
  { id: 'github', name: 'GitHub token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g },
  { id: 'aws', name: 'AWS access key id', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'slack', name: 'Slack token', regex: /\bxox[abposr]-[A-Za-z0-9-]{20,}\b/g },
  { id: 'google', name: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'npm', name: 'npm token', regex: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'stripe', name: 'Stripe live secret key', regex: /\b[sr]k_live_[0-9a-zA-Z]{24,}\b/g },
  { id: 'huggingface', name: 'Hugging Face token', regex: /\bhf_[A-Za-z0-9]{34,}\b/g },
  { id: 'private-key', name: 'Private key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
];

/** Cheap pre-filter so most lines skip the full pattern list. */
const PREFILTER = /sk-|gh[pousr]_|github_pat_|AKIA|ASIA|xox|AIza|npm_|_live_|hf_|PRIVATE KEY/;

export interface SecretMatch {
  pattern: SecretPattern;
  value: string;
}

/** Localized display name of a credential type. */
export function secretName(p: SecretPattern): string {
  return tr(`secret.${p.id}`, p.name);
}

export function findSecrets(text: string): SecretMatch[] {
  if (!PREFILTER.test(text)) return [];
  const out: SecretMatch[] = [];
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    for (const m of text.matchAll(pattern.regex)) {
      out.push({ pattern, value: m[0] });
    }
  }
  return out;
}

/** Mask a secret so findings never print it in full. */
export function mask(value: string): string {
  if (value.startsWith('-----BEGIN')) return value;
  if (value.length <= 12) return `${value.slice(0, 2)}…`;
  return `${value.slice(0, 7)}…${value.slice(-4)}`;
}

/** Mask every secret inside an arbitrary string. */
export function maskAll(text: string): string {
  let out = text;
  for (const { value } of findSecrets(text)) {
    out = out.split(value).join(mask(value));
  }
  return out;
}

const SECRET_KEY_NAME = /(?:^|_|-)(?:api_?key|token|secret|password|passwd|pwd|credential|auth)(?:$|_|-)/i;

/**
 * A config value stored under a secret-looking key name, e.g. env.GITHUB_TOKEN.
 * Values that reference a variable (${FOO}, $FOO) are not plaintext.
 */
export function isPlaintextSecretEntry(key: string, value: unknown): boolean {
  if (typeof value !== 'string' || value.length < 8) return false;
  if (!SECRET_KEY_NAME.test(key)) return false;
  if (/^\$\{?[A-Za-z_]/.test(value)) return false;
  if (/^(?:true|false|null|none|changeme|xxx+|your[-_].*|<.*>)$/i.test(value)) return false;
  return true;
}
