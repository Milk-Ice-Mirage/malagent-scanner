import { tr } from '../i18n/index.js';

export interface SecretPattern {
  id: string;
  name: string;
  regex: RegExp;
  /** Matches that look like this format but are not a secret in context, e.g. public ids. */
  ignore?: (text: string, index: number) => boolean;
  /** Capture group that holds the secret, when the match also includes its context (e.g. the variable name). */
  group?: number;
  /** Extra check on the captured value. */
  accept?: (value: string) => boolean;
}

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** A value that looks like a real random credential, not a placeholder, path or variable reference. */
function looksRandom(v: string): boolean {
  if (/^(?:\$|<|\*|x{6,}|your|example|changeme|redacted|placeholder|dummy|test|fake)/i.test(v)) return false;
  if (!/[A-Za-z]/.test(v) || !/\d/.test(v)) return false;
  if (/^[a-z]+(?:[._/-][a-z]+)*$/i.test(v)) return false; // words, paths, dotted names
  return entropy(v) >= 3.6;
}

/**
 * High-confidence credential formats only. Generic "password=..." heuristics
 * are deliberately left out: false positives are bugs.
 */
export const SECRET_PATTERNS: SecretPattern[] = [
  { id: 'anthropic', name: 'Anthropic API key', regex: /sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}/g },
  { id: 'openai', name: 'OpenAI API key', regex: /sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g },
  { id: 'github', name: 'GitHub token', regex: /(?<![A-Za-z0-9_+/-])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})(?![A-Za-z0-9_-])/g },
  {
    id: 'aws',
    name: 'AWS access key id',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    // A pre-signed S3 URL carries the issuer's public key id, not a secret of yours.
    ignore: (text, i) => /(?:X-Amz-Credential|AWSAccessKeyId)(?:=|%3D)$/i.test(text.slice(Math.max(0, i - 24), i)),
  },
  { id: 'slack', name: 'Slack token', regex: /\bxox[abposr]-[A-Za-z0-9-]{20,}\b/g },
  {
    id: 'google',
    name: 'Google API key',
    regex: /(?<![A-Za-z0-9_+/-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g,
    // Firebase web config (apiKey next to authDomain) is public by design.
    ignore: (text, i) => /authDomain/.test(text.slice(i, i + 160)),
  },
  { id: 'npm', name: 'npm token', regex: /(?<![A-Za-z0-9_+/-])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_-])/g },
  { id: 'stripe', name: 'Stripe live secret key', regex: /\b[sr]k_live_[0-9a-zA-Z]{24,}\b/g },
  { id: 'huggingface', name: 'Hugging Face token', regex: /(?<![A-Za-z0-9_+/-])hf_[A-Za-z0-9]{34,}(?![A-Za-z0-9_-])/g },
  {
    // Catch-all for formats without a known prefix: an env-style credential variable set to a random-looking value.
    id: 'env-assignment',
    name: 'Credential in an environment variable',
    regex: /\b[A-Z][A-Z0-9_]*(?:API_KEY|APIKEY|AUTH_TOKEN|ACCESS_TOKEN|SECRET_KEY|SECRET|TOKEN|PASSWORD|PASSWD)\b["']?\s*(?:=>|=|:)\s*["']?([A-Za-z0-9_\-.+/=]{24,})/g,
    group: 1,
    accept: looksRandom,
  },
  { id: 'private-key', name: 'Private key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
];

/** Cheap pre-filter so most lines skip the full pattern list. */
const PREFILTER = /sk-|gh[pousr]_|github_pat_|AKIA|ASIA|xox|AIza|npm_|_live_|hf_|PRIVATE KEY|TOKEN|API_?KEY|SECRET|PASSW/;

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
      if (pattern.ignore?.(text, m.index ?? 0)) continue;
      const value = pattern.group ? m[pattern.group] : m[0];
      if (!value || (pattern.accept && !pattern.accept(value))) continue;
      // A value already reported by a specific pattern is not reported again by the catch-all.
      if (pattern.group && out.some((o) => o.value === value || value.includes(o.value))) continue;
      out.push({ pattern, value });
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
