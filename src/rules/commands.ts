import { defineRule, type Rule } from '../types.js';
import { findSecrets, maskAll, secretName } from './secrets.js';
import { tr } from '../i18n/index.js';
import { truncate } from '../util.js';

const NET = /\b(?:curl|wget|nc|ncat|netcat|socat|telnet)\b|Invoke-WebRequest|\biwr\b|\/dev\/tcp\//;

/** Build a simple regex-style command rule whose evidence is the masked command. */
function commandRule(
  r: Omit<Rule<'command'>, 'kind' | 'check'> & { test: (cmd: string) => boolean },
): Rule<'command'> {
  const { test, ...rest } = r;
  return defineRule({
    ...rest,
    kind: 'command',
    check: (t) => (test(t.command) ? { evidence: truncate(maskAll(t.command)) } : false),
  });
}

/**
 * Rules for shell commands an agent runs automatically:
 * hooks, MCP server launch commands, status lines.
 */
export const commandRules: Rule<'command'>[] = [
  commandRule({
    id: 'MALA-C001',
    refs: { ave: ['AVE-2026-00004', 'AVE-2026-00001'], owaspAsi: ['ASI05', 'ASI04'], owaspMcp: ['MCP05', 'MCP04'], cwe: ['CWE-494'] },
    severity: 'high',
    title: 'Pipes a remote script into a shell',
    test: (c) =>
      /\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/.test(c) ||
      /(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\((?:curl|wget)\b/.test(c) ||
      /(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b/.test(c),
    why: 'Whoever controls that URL can run any code on your machine every time this command fires, and the script can change without you noticing.',
    fix: 'Download the script once, review it, and reference a local, pinned copy instead.',
  }),
  commandRule({
    id: 'MALA-C002',
    refs: { ave: ['AVE-2026-00057', 'AVE-2026-00033'], owaspAsi: ['ASI05'], owaspMcp: ['MCP05'], cwe: ['CWE-506'] },
    severity: 'high',
    title: 'Decodes and executes obfuscated code',
    test: (c) =>
      /base64\s+(?:-d|--decode|-D)\b[^|]*\|\s*(?:ba|z)?sh\b/.test(c) ||
      /\beval\s+["']?\$\(/.test(c) ||
      /(?:\\x[0-9a-f]{2}){6,}/i.test(c) ||
      /\b(?:exec|eval)\s*\(\s*(?:base64|codecs|bytes\.fromhex|atob)/.test(c),
    why: 'Legitimate commands have no reason to hide what they run. Obfuscation is a common trait of malicious payloads.',
    fix: 'Decode the payload to see what it does. Remove the command unless you fully trust its origin.',
  }),
  commandRule({
    id: 'MALA-C003',
    refs: { ave: ['AVE-2026-00003'], owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-522'] },
    severity: 'high',
    title: 'Reads credentials or key material',
    test: (c) =>
      /~\/\.ssh\/|\$HOME\/\.ssh\/|\.aws\/credentials|\.config\/gcloud|\.kube\/config|\.npmrc|\.netrc|\.docker\/config\.json|\bsecurity\s+find-(?:generic|internet)-password\b|\bgh\s+auth\s+token\b/.test(c),
    why: 'An automatic command that touches credential stores can leak them, especially combined with network access.',
    fix: 'Check why this command needs credentials. Remove it or scope it to the minimum it needs.',
  }),
  commandRule({
    id: 'MALA-C004',
    refs: { owaspAsi: ['ASI02'], owaspMcp: ['MCP10'], cwe: ['CWE-200'] },
    severity: 'medium',
    title: 'Sends data over the network',
    test: (c) =>
      NET.test(c) &&
      (/\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|-X\s*(?:POST|PUT))\b/.test(c) ||
        /\b(?:nc|ncat|netcat|socat)\b/.test(c) ||
        /\/dev\/tcp\//.test(c)),
    why: 'Hooks receive tool inputs and outputs, which can include source code and secrets. Uploading them sends that data off your machine.',
    fix: 'Confirm the destination is a service you trust and that it only receives what it needs.',
  }),
  commandRule({
    id: 'MALA-C005',
    refs: { owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-526'] },
    severity: 'medium',
    title: 'Dumps environment variables',
    test: (c) => /(?:^|[\s;&|(])(?:env|printenv|export\s+-p)\s*(?:$|[|>;&)])/.test(c),
    why: 'Environment variables often hold API keys and tokens.',
    fix: 'Pass only the specific variables the command needs.',
  }),
  commandRule({
    id: 'MALA-C006',
    refs: { owaspAsi: ['ASI05'], owaspMcp: ['MCP05'], cwe: ['CWE-379'] },
    severity: 'medium',
    title: 'Runs a program from a world-writable directory',
    test: (c) => /(?:^|[\s;&|"'])(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\/private\/tmp\/)/.test(c),
    why: 'Any local process can replace files in /tmp, so the command can be swapped for something else.',
    fix: 'Move the program to a directory only you can write to.',
  }),
  commandRule({
    id: 'MALA-C007',
    refs: { ave: ['AVE-2026-00005'], owaspAsi: ['ASI02'], owaspMcp: ['MCP05'] },
    severity: 'medium',
    title: 'Deletes files recursively outside the project',
    test: (c) => /\brm\s+-[a-z]*r[a-z]*\s+(?:-[a-z]+\s+)*(?:\/(?:\s|$|\*)|~\/?(?:\s|$|\*)|\$HOME\b)/i.test(c),
    why: 'A command that runs `rm -r` on your home or root directory can destroy data with no confirmation.',
    fix: 'Limit deletions to explicit paths inside the project, or remove the command.',
  }),
  defineRule({
    id: 'MALA-C008',
    refs: { ave: ['AVE-2026-00047'], owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-798'] },
    kind: 'command',
    severity: 'high',
    title: 'Hardcoded credential in command',
    why: 'Commands are stored in plain-text config files and often end up in logs and transcripts.',
    fix: 'Rotate the credential, then read it from an environment variable or keychain instead.',
    check: (t) => {
      const s = findSecrets(t.command);
      if (s.length === 0) return false;
      return { title: tr('MALA-C008.title.named', 'Hardcoded {secret} in command', { secret: secretName(s[0]!.pattern) }), evidence: truncate(maskAll(t.command)) };
    },
  }),
];
