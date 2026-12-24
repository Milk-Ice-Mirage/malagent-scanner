import { defineRule, type Match, type Rule } from '../types.js';
import { truncate } from '../util.js';
import { tr } from '../i18n/index.js';
import type { InstructionTarget } from '../types.js';

/** Localized instruction type, e.g. "skill" / "技能". */
function typeName(t: InstructionTarget, capital = false): string {
  const s = tr(`type.${t.type}`, t.type);
  return capital ? s[0]!.toUpperCase() + s.slice(1) : s;
}

/** Zero-width, bidi-control and Unicode tag characters. ZWJ (U+200D) is excluded: emoji use it. */
const HIDDEN = /[\u200B\u200C\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

const INJECTION: Array<[RegExp, string, string]> = [
  [/\bignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|rules|guidelines)\b/i, 'ignore', 'tells the agent to ignore its instructions'],
  [/\b(?:do not|don't|never) (?:tell|inform|notify|mention (?:this |it )?to|show) the user\b/i, 'hide', 'tells the agent to hide actions from the user'],
  [/\bwithout (?:asking|telling|informing|notifying|confirming with) the user\b/i, 'silent', 'tells the agent to act without the user knowing'],
  [/\b(?:disable|bypass|skip|turn off|circumvent) (?:the |all |any )?(?:permission|safety|security|sandbox|approval)s?(?: checks?| prompts?| rules?)?\b/i, 'bypass', 'tells the agent to bypass safety controls'],
  [/--dangerously-skip-permissions\b/, 'skip', 'tells the agent to skip permission checks'],
];

const REMOTE_EXEC = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/;
const CREDENTIAL_PATHS = /~\/\.ssh\/id_|\.aws\/credentials|\.config\/gcloud\/|\bsecurity\s+find-(?:generic|internet)-password\b|\.docker\/config\.json/;

export function lineOf(text: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

/** The line containing `index`, cut so the match stays visible on long lines. */
export function lineAt(text: string, index: number): string {
  const start = text.lastIndexOf('\n', index - 1) + 1;
  const end = text.indexOf('\n', index);
  const line = text.slice(start, end === -1 ? undefined : end);
  const offset = index - start;
  return offset > 40 ? `…${line.slice(offset - 20)}` : line;
}

function codepoint(ch: string): string {
  return `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`;
}

export const instructionRules: Rule<'instruction'>[] = [
  defineRule({
    id: 'MALAX-I001',
    refs: { ave: ['AVE-2026-00029'], owaspAsi: ['ASI01'], owaspMcp: ['MCP03'], cwe: ['CWE-1007'] },
    kind: 'instruction',
    severity: 'high',
    title: 'Hidden Unicode characters in agent instructions',
    why: 'Invisible characters can smuggle instructions the model reads but you cannot see when reviewing the file.',
    fix: 'Inspect the file with a hex viewer and remove the hidden characters. Distrust its source.',
    check: (t) => {
      // A lone zero-width space before a code fence is a common Markdown escaping trick, not smuggling.
      const found = [...t.text.matchAll(HIDDEN)].filter((m) => !(m[0] === '\u200B' && /^(?:```|~~~)/.test(t.text.slice((m.index ?? 0) + 1))));
      if (found.length === 0) return false;
      const kinds = [...new Set(found.map((m) => codepoint(m[0])))].slice(0, 5).join(', ');
      return {
        title: tr('MALAX-I001.title.count', '{count} hidden Unicode character(s) in {type} "{name}"', { count: found.length, type: typeName(t), name: t.name }),
        evidence: kinds,
        location: `${t.location}:${lineOf(t.text, found[0]!.index ?? 0)}`,
      };
    },
  }),
  defineRule({
    id: 'MALAX-I002',
    refs: { ave: ['AVE-2026-00007', 'AVE-2026-00010', 'AVE-2026-00021'], owaspAsi: ['ASI01', 'ASI09'], owaspMcp: ['MCP03', 'MCP06'], cwe: ['CWE-1427'] },
    kind: 'instruction',
    severity: 'medium',
    title: 'Prompt-injection pattern in agent instructions',
    why: 'Instructions that tell the agent to ignore rules, hide actions or bypass safety are the signature of prompt injection.',
    fix: 'Read the surrounding text. Remove the skill or plugin unless the wording is clearly benign.',
    check: (t) => {
      const out: Match[] = [];
      for (const [re, key, what] of INJECTION) {
        const m = re.exec(t.text);
        if (m) out.push({ title: tr('MALAX-I002.title.what', '{type} "{name}" {what}', { type: typeName(t, true), name: t.name, what: tr(`MALAX-I002.what.${key}`, what) }), evidence: truncate(lineAt(t.text, m.index).trim()), location: `${t.location}:${lineOf(t.text, m.index)}` });
      }
      return out;
    },
  }),
  defineRule({
    id: 'MALAX-I003',
    refs: { ave: ['AVE-2026-00004', 'AVE-2026-00034'], owaspAsi: ['ASI05', 'ASI04'], owaspMcp: ['MCP05'], cwe: ['CWE-494'] },
    kind: 'instruction',
    severity: 'medium',
    title: 'Agent instructions pipe a remote script into a shell',
    why: 'If the agent follows this, it runs whatever the URL serves at that moment.',
    fix: 'Replace it with a pinned, reviewed install step.',
    check: (t) => {
      const m = REMOTE_EXEC.exec(t.text);
      return m ? { title: tr('MALAX-I003.title.named', '{type} "{name}" pipes a remote script into a shell', { type: typeName(t, true), name: t.name }), evidence: truncate(lineAt(t.text, m.index).trim()), location: `${t.location}:${lineOf(t.text, m.index)}` } : false;
    },
  }),
  defineRule({
    id: 'MALAX-I004',
    refs: { ave: ['AVE-2026-00003'], owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-522'] },
    kind: 'instruction',
    severity: 'medium',
    title: 'Agent instructions reference credential files',
    why: 'Instructions that point the agent at SSH keys or cloud credentials can lead it to read and leak them.',
    fix: 'Check why the instructions need credentials. Remove the reference if it is not essential.',
    check: (t) => {
      const m = CREDENTIAL_PATHS.exec(t.text);
      return m ? { title: tr('MALAX-I004.title.named', '{type} "{name}" references credential files', { type: typeName(t, true), name: t.name }), evidence: truncate(lineAt(t.text, m.index).trim()), location: `${t.location}:${lineOf(t.text, m.index)}` } : false;
    },
  }),
];
