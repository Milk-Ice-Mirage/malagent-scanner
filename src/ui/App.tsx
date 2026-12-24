import React, { useEffect, useMemo, useState } from 'react';
import { Box, Text, useApp, useInput } from 'ink';
import Spinner from 'ink-spinner';
import type { Category, Finding, Severity } from '../types.js';
import type { ScanEvent, ScanResult } from '../engine.js';
import { grade } from '../score.js';
import { tr } from '../i18n/index.js';
import { catLabel, findingsCount, gradeLabel, padDisplay, refsLine, sevLabel, stageLabel, stateSummary, statusTag } from '../report/labels.js';

const SEV_COLOR: Record<Severity, string> = { high: 'red', medium: 'yellow', low: 'cyan' };

type StageState = { status: 'pending' | 'running' | 'done'; count?: number; done?: number; total?: number };

export interface AppProps {
  categories: Category[];
  /** Starts the scan and reports progress. */
  scan: (onEvent: (e: ScanEvent) => void) => Promise<ScanResult>;
  /** Filters findings for display (severity threshold). */
  filter: (f: Finding[]) => Finding[];
  interactive: boolean;
  onDone: (result: ScanResult | undefined, error?: Error) => void;
}

function Bar({ done, total, width = 20 }: { done: number; total: number; width?: number }) {
  const filled = total > 0 ? Math.round((done / total) * width) : 0;
  return (
    <Text>
      <Text color="green">{'█'.repeat(filled)}</Text>
      <Text color="gray">{'░'.repeat(width - filled)}</Text>
      <Text color="gray">
        {' '}
        {done}/{total}
      </Text>
    </Text>
  );
}

function Stage({ category, state }: { category: Category; state: StageState }) {
  const label = padDisplay(stageLabel(category), 23);
  if (state.status === 'running') {
    return (
      <Text>
        <Text color="yellow">
          <Spinner type="dots" />
        </Text>{' '}
        {label}
        {state.total !== undefined && <Bar done={state.done ?? 0} total={state.total} />}
      </Text>
    );
  }
  if (state.status === 'done') {
    const n = state.count ?? 0;
    return (
      <Text>
        <Text color="green">✔</Text> {label}
        <Text color={n > 0 ? 'yellow' : 'gray'}>{n === 0 ? tr('ui.clean', 'clean') : findingsCount(n)}</Text>
      </Text>
    );
  }
  return (
    <Text color="gray">
      ○ {label}
    </Text>
  );
}

function Score({ score }: { score: number }) {
  const g = grade(score);
  const color = g === 'good' ? 'green' : g === 'attention' ? 'yellow' : 'red';
  const icon = g === 'good' ? '✅' : g === 'attention' ? '⚠️ ' : '🚨';
  return (
    <Text>
      {tr('ui.score', 'Score')}{'  '}
      <Text color={color} bold>
        {score} / 100
      </Text>
      {'  '}
      {icon} {gradeLabel(g)}
    </Text>
  );
}

function Row({ f, selected }: { f: Finding; selected: boolean }) {
  const tag = statusTag(f);
  const muted = f.status === 'accepted' || f.status === 'ignored';
  return (
    <Text wrap="truncate-end">
      <Text color="cyan">{selected ? '❯ ' : '  '}</Text>
      <Text color={muted ? 'gray' : SEV_COLOR[f.severity]} bold={selected}>
        {padDisplay(sevLabel(f.severity), 7)}
      </Text>
      <Text color="gray">{padDisplay(catLabel(f.category), 8)}</Text>
      <Text bold={selected} dimColor={muted}>
        {f.title}
      </Text>
      {f.occurrences > 1 && <Text color="gray"> ×{f.occurrences}</Text>}
      {tag && <Text color={f.status === 'new' ? 'green' : 'gray'}> [{tag}]</Text>}
    </Text>
  );
}

function Details({ f }: { f: Finding }) {
  return (
    <Box flexDirection="column" borderStyle="round" borderColor="gray" paddingX={1} marginTop={1}>
      <Text color="gray" wrap="truncate-middle">
        {f.location}
      </Text>
      {f.evidence && <Text wrap="truncate-end">{f.evidence}</Text>}
      <Text>
        <Text bold>{tr('ui.why', 'Why')} </Text>
        {f.why}
      </Text>
      <Text>
        <Text bold>{tr('ui.fix', 'Fix')} </Text>
        {f.fix}
      </Text>
      {f.statusReason && <Text color="gray">{tr('ui.statusReason', 'Reason: {reason}', { reason: f.statusReason })}</Text>}
      <Text color="gray">
        {f.id} · {f.rule} · {f.plugin}
        {f.occurrences > 1 ? ` · ${tr('ui.foundIn', 'found in {count} places', { count: f.occurrences })}` : ''}
      </Text>
      {refsLine(f.refs) && (
        <Text color="gray">
          {tr('ui.refs', 'Refs')} {refsLine(f.refs)}
        </Text>
      )}
    </Box>
  );
}

export function App({ categories, scan, filter, interactive, onDone }: AppProps) {
  const { exit } = useApp();
  const [agents, setAgents] = useState<string[] | undefined>();
  const [tools, setTools] = useState<string[]>([]);
  const [stages, setStages] = useState<Record<string, StageState>>(() => Object.fromEntries(categories.map((c) => [c, { status: 'pending' }])));
  const [result, setResult] = useState<ScanResult | undefined>();
  const [error, setError] = useState<Error | undefined>();
  const [cursor, setCursor] = useState(0);
  const [open, setOpen] = useState(true);

  const findings = useMemo(() => (result ? filter(result.findings) : []), [result, filter]);
  // Keep the live frame shorter than the terminal: taller frames force full-screen redraws.
  const windowSize = Math.max(3, Math.min(10, (process.stdout.rows || 30) - 25));

  useEffect(() => {
    scan((e) => {
      if (e.type === 'agents') {
        setAgents(e.agents.filter((a) => a.kind !== 'tool').map((a) => a.name));
        setTools(e.agents.filter((a) => a.kind === 'tool').map((a) => a.name));
      }
      else if (e.type === 'stage') setStages((s) => ({ ...s, [e.category]: { ...s[e.category], status: e.status, count: e.count } }));
      else if (e.type === 'progress') setStages((s) => ({ ...s, [e.category]: { ...s[e.category]!, done: e.done, total: e.total } }));
    }).then(setResult, setError);
  }, []);

  // Non-interactive: print the final frame and leave.
  useEffect(() => {
    if ((result && (!interactive || findings.length === 0)) || error) {
      const t = setTimeout(() => {
        onDone(result, error);
        exit();
      }, 0);
      return () => clearTimeout(t);
    }
  }, [result, error, interactive, findings.length]);

  useInput(
    (input, key) => {
      if (input === 'q' || key.escape || (key.ctrl && input === 'c')) {
        onDone(result);
        exit();
      } else if (key.upArrow || input === 'k') setCursor((c) => Math.max(0, c - 1));
      else if (key.downArrow || input === 'j') setCursor((c) => Math.min(findings.length - 1, c + 1));
      else if (key.return || input === ' ') setOpen((o) => !o);
    },
    { isActive: interactive && !!result && findings.length > 0 },
  );

  const start = Math.min(Math.max(0, cursor - Math.floor(windowSize / 2)), Math.max(0, findings.length - windowSize));
  const visible = findings.slice(start, start + windowSize);
  const selected = findings[cursor];

  return (
    <Box flexDirection="column" paddingY={1}>
      <Text>
        🌶️ <Text bold>mala</Text> <Text color="gray">— {tr('ui.header', 'agent security checkup')}</Text>
      </Text>
      <Text color="gray">
        {tr('ui.agents', 'Agents')}: {agents === undefined ? tr('ui.detecting', 'detecting…') : agents.length > 0 ? agents.join(', ') : tr('ui.noneFound', 'none found')}
        {tools.length > 0 && ` · ${tr('ui.addons', 'Add-ons')}: ${tools.join(', ')}`}
      </Text>
      <Box flexDirection="column" marginTop={1}>
        {categories.map((c) => (
          <Stage key={c} category={c} state={stages[c]!} />
        ))}
      </Box>

      {error && (
        <Box marginTop={1}>
          <Text color="red">✖ {error.message}</Text>
        </Box>
      )}

      {result && (
        <Box flexDirection="column" marginTop={1}>
          <Text color="gray">{'─'.repeat(Math.min(60, (process.stdout.columns || 60) - 2))}</Text>
          <Score score={result.score} />
          {stateSummary(result).length > 0 && <Text color="gray">{stateSummary(result).join(' · ')}</Text>}
          {findings.length === 0 ? (
            <Text color="green">{tr('ui.noFindings', 'No findings.')} 🌶️</Text>
          ) : !interactive ? null : (
            <Box flexDirection="column" marginTop={1}>
              {start > 0 && <Text color="gray">  {tr('ui.more.up', '↑ {count} more', { count: start })}</Text>}
              {visible.map((f, i) => (
                <Row key={f.id} f={f} selected={start + i === cursor} />
              ))}
              {start + windowSize < findings.length && <Text color="gray">  {tr('ui.more.down', '↓ {count} more', { count: findings.length - start - windowSize })}</Text>}
              {open && selected && <Details f={selected} />}
              <Text color="gray">{'\n'}{tr('ui.keys', '↑↓ select · enter details · q quit')}</Text>
            </Box>
          )}
          {result.errors.length > 0 && <Text color="yellow">{tr('ui.ruleErrors', '{count} rule error(s) — run with --json for details', { count: result.errors.length })}</Text>}
        </Box>
      )}
    </Box>
  );
}
