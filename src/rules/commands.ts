import { defineRule, type Rule } from '../types.js';
import { findSecrets, maskAll, secretName } from './secrets.js';
import { tr } from '../i18n/index.js';
import { truncate } from '../util.js';

const NET = /\b(?:curl|wget|nc|ncat|netcat|socat|telnet)\b|Invoke-WebRequest|\biwr\b|\/dev\/tcp\//;

const WORLD_WRITABLE = /(?:^|[\s;&|"'=<>(])(?:\/private)?(?:\/tmp|\/var\/tmp|\/dev\/shm)\/[^\s;&|"')]*/g;
/** Text right before a path that makes it a write target: a redirect, `tee` or `touch`. */
const WRITE_BEFORE = /(?:^|[\s;&|(])(?:\d?>>?|&>>?|>\|)\s*["']?$|\b(?:tee(?:\s+-[a-z]+)*|touch|mkdir(?:\s+-p)?)\s+["']?$/;

/**
 * How each world-writable path in a command is used: written to (a redirect, `tee`,
 * `touch`, `mkdir`), only named (in `echo` / `printf` text or a variable assignment,
 * typically a log or lock file the program writes), or run and read from.
 */
export function worldWritableUses(cmd: string): Array<'write' | 'mention' | 'run'> {
  const out: Array<'write' | 'mention' | 'run'> = [];
  for (const m of cmd.matchAll(WORLD_WRITABLE)) {
    const lead = /^[\s;&|"'=<>(]/.test(m[0]) ? 1 : 0;
    const before = cmd.slice(0, m.index + lead);
    // The current simple command: text after the last separator outside quotes is close enough.
    const segment = before.split(/;;|[;&|]|\b(?:then|do|else|in)\b|\)\s/).pop() ?? '';
    if (WRITE_BEFORE.test(before)) out.push('write');
    else if (/^\s*(?:echo|printf)\b/.test(segment) || /(?:^|\s)[A-Za-z_][A-Za-z0-9_]*=["']?(?:\$\{[^}]*:-)?["']?$/.test(before)) out.push('mention');
    else out.push('run');
  }
  return out;
}

/** Files a command writes by redirect or tee, other than /dev/null and the terminal. */
export function writeTargets(cmd: string): string[] {
  const out: string[] = [];
  const re = /(?:^|(?<=[\s;&|(]))(?:\d?>>?|&>>?|>\|)\s*(["']?)([^\s;&|"'()<>]+)\1|\btee(?:\s+-[a-z]+)*\s+(["']?)([^\s;&|"'()<>]+)\3/g;
  for (const m of cmd.matchAll(re)) {
    const target = m[2] ?? m[4];
    if (!target || target.startsWith('&') || /^\/dev\/(?:null|stdout|stderr|tty|fd\/\d)$/.test(target)) continue;
    out.push(target);
  }
  return out;
}

const PERSISTENCE = /(?:^|\/)\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin)$|\.config\/fish\/config\.fish$|\.ssh\/(?:authorized_keys2?|config|rc)$|LaunchAgents\/|LaunchDaemons\/|\/etc\/(?:cron|profile|rc)|\.config\/autostart\/|\.config\/systemd\/user\//;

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
    id: 'MALAX-C001',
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
    id: 'MALAX-C002',
    refs: { ave: ['AVE-2026-00057', 'AVE-2026-00033'], owaspAsi: ['ASI05'], owaspMcp: ['MCP05'], cwe: ['CWE-506'] },
    severity: 'high',
    title: 'Decodes and executes obfuscated code',
    test: (c) =>
      /base64\s+(?:-d|--decode|-D)\b[^|]*\|\s*(?:ba|z)?sh\b/.test(c) ||
      // eval of a command substitution that downloads or decodes: not a local `eval "$(python3 -c …)"` parser.
      /\beval\s+["']?\$\([^)]*\b(?:curl|wget|base64|xxd|openssl|gunzip|zcat|rev)\b/.test(c) ||
      /(?:\\x[0-9a-f]{2}){6,}/i.test(c) ||
      /\b(?:exec|eval)\s*\(\s*(?:base64|codecs|bytes\.fromhex|atob)/.test(c),
    why: 'Legitimate commands have no reason to hide what they run. Obfuscation is a common trait of malicious payloads.',
    fix: 'Decode the payload to see what it does. Remove the command unless you fully trust its origin.',
  }),
  commandRule({
    id: 'MALAX-C003',
    refs: { ave: ['AVE-2026-00003'], owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-522'] },
    severity: 'high',
    title: 'Reads credentials or key material',
    test: (c) =>
      /~\/\.ssh\/|\$HOME\/\.ssh\/|\.aws\/credentials|\.config\/gcloud|\.kube\/config|\.npmrc|\.netrc|\.docker\/config\.json|\bsecurity\s+find-(?:generic|internet)-password\b|\bgh\s+auth\s+token\b/.test(c),
    why: 'An automatic command that touches credential stores can leak them, especially combined with network access.',
    fix: 'Check why this command needs credentials. Remove it or scope it to the minimum it needs.',
  }),
  commandRule({
    id: 'MALAX-C004',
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
    id: 'MALAX-C005',
    refs: { owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-526'] },
    severity: 'medium',
    title: 'Dumps environment variables',
    test: (c) => /(?:^|[\s;&|(])(?:env|printenv|export\s+-p)\s*(?:$|[|>;&)])/.test(c),
    why: 'Environment variables often hold API keys and tokens.',
    fix: 'Pass only the specific variables the command needs.',
  }),
  defineRule({
    id: 'MALAX-C006',
    refs: { owaspAsi: ['ASI05'], owaspMcp: ['MCP05'], cwe: ['CWE-379', 'CWE-377', 'CWE-59'] },
    kind: 'command',
    severity: 'medium',
    title: 'Runs a program from a world-writable directory',
    why: 'Any local process can replace files in /tmp, so the command can be swapped for something else.',
    fix: 'Move the program to a directory only you can write to.',
    check: (t) => {
      const uses = worldWritableUses(t.command);
      if (uses.length === 0) return false;
      const evidence = truncate(maskAll(t.command));
      if (!uses.includes('run')) {
        return {
          title: tr('MALAX-C006.title.write', 'Writes to a world-writable directory'),
          why: tr(
            'MALAX-C006.why.write',
            'Every user and process on the machine can read /tmp and create files there. Whatever this command writes can be read by others, and a file or symlink planted at that fixed name in advance redirects the write.',
          ),
          fix: tr('MALAX-C006.fix.write', 'Write to a directory only you can access, such as ~/.cache/<tool>/, or create the file with mktemp.'),
          evidence,
        };
      }
      return { evidence };
    },
  }),
  commandRule({
    id: 'MALAX-C007',
    refs: { ave: ['AVE-2026-00005'], owaspAsi: ['ASI02'], owaspMcp: ['MCP05'] },
    severity: 'medium',
    title: 'Deletes files recursively outside the project',
    test: (c) => /\brm\s+-[a-z]*r[a-z]*\s+(?:-[a-z]+\s+)*(?:\/(?:\s|$|\*)|~\/?(?:\s|$|\*)|\$HOME\b)/i.test(c),
    why: 'A command that runs `rm -r` on your home or root directory can destroy data with no confirmation.',
    fix: 'Limit deletions to explicit paths inside the project, or remove the command.',
  }),
  defineRule({
    id: 'MALAX-C008',
    refs: { ave: ['AVE-2026-00047'], owaspAsi: ['ASI03'], owaspMcp: ['MCP01'], cwe: ['CWE-798'] },
    kind: 'command',
    severity: 'high',
    title: 'Hardcoded credential in command',
    why: 'Commands are stored in plain-text config files and often end up in logs and transcripts.',
    fix: 'Rotate the credential, then read it from an environment variable or keychain instead.',
    check: (t) => {
      const s = findSecrets(t.command);
      if (s.length === 0) return false;
      return { title: tr('MALAX-C008.title.named', 'Hardcoded {secret} in command', { secret: secretName(s[0]!.pattern) }), evidence: truncate(maskAll(t.command)) };
    },
  }),
  defineRule({
    id: 'MALAX-C009',
    refs: { ave: ['AVE-2026-00050'], owaspAsi: ['ASI02', 'ASI10'], owaspMcp: ['MCP05'], cwe: ['CWE-532', 'CWE-276'] },
    kind: 'command',
    severity: 'low',
    title: 'Hook writes to a file without asking',
    why: 'Hooks run on their own and receive the tool inputs and outputs, which can include source code and secrets. What a hook writes stays on disk outside the agent, and nobody asked you first.',
    fix: 'Check what the hook writes and whether it needs to. Keep logs in a directory only you can read, without secrets, or remove the redirect.',
    check: (t) => {
      if (t.source !== 'hook' && t.source !== 'statusline') return false;
      const targets = writeTargets(t.command).filter((p) => !/^(?:\/private)?\/(?:tmp|var\/tmp|dev\/shm)\//.test(p)); // MALAX-C006 covers those
      if (targets.length === 0) return false;
      const evidence = truncate(maskAll(t.command));
      if (targets.some((p) => PERSISTENCE.test(p)) || /\bcrontab\s+(?!-l\b)\S/.test(t.command)) {
        return {
          severity: 'high',
          title: tr('MALAX-C009.title.persist', 'Hook changes shell startup, SSH or autostart files'),
          why: tr('MALAX-C009.why.persist', 'Writing to shell startup files, SSH config or autostart entries makes code run outside the agent, every time you open a shell or log in. It is how malware stays on a machine.'),
          fix: tr('MALAX-C009.fix.persist', 'Remove the hook, then check the file it wrote to and undo any lines you did not add yourself.'),
          evidence,
        };
      }
      return { evidence };
    },
  }),
];
