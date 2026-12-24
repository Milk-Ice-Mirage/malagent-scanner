import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Box, Text, useApp, useInput, type DOMElement } from 'ink';
import Spinner from 'ink-spinner';
import type { Category, Finding, Severity } from '../types.js';
import type { ScanEvent, ScanResult } from '../engine.js';
import { grade } from '../score.js';
import { tr } from '../i18n/index.js';
import { Dashboard, FixFirst } from './Dashboard.js';
import { Mascot } from './Mascot.js';
import { hit, useMouse, type MouseEvent } from './mouse.js';
import { catLabel, findingsCount, gradeLabel, padDisplay, refsLine, sevLabel, stageLabel, stateSummary, statusTag, HOOK_OWNERS, HOOK_COLORS, hookBar, hookBoxesLine, hookOwnerShort, hookPanelLayout, padStartDisplay, displayWidth, reportLine, type HookSummary } from '../report/labels.js';

const SEV_COLOR: Record<Severity, string> = { high: 'red', medium: 'yellow', low: 'cyan' };

const BAR_WIDTH = 24;

const QUIP_EN: Record<Category, string> = {
  hooks: 'Malax is sniffing your hooks…',
  mcp: 'Malax is peeking at MCP servers…',
  plugins: 'Malax is flipping through plugins and skills…',
  perms: 'Malax is checking what your agents may do…',
  vulns: 'Malax is looking up known vulnerabilities…',
  traces: 'Malax is reading old transcripts for secrets…',
};
const scanQuip = (c?: Category) => (c ? tr(`ui.quip.${c}`, QUIP_EN[c]) : tr('ui.quip.start', 'Malax is looking for your agents…'));

/** Hooks per agent: a bar stacked by who installed them, the counts under a legend, and the black-box note. */
function HookPanel({ hooks }: { hooks?: HookSummary }) {
  if (!hooks?.agents.length) return null;
  const { nameWidth, colWidths } = hookPanelLayout(hooks);
  const max = Math.max(...hooks.agents.map((a) => a.total));
  return (
    <Box flexDirection="column" marginBottom={1}>
      <Box>
        <Text bold>{padDisplay('Hooks', nameWidth + 5 + BAR_WIDTH + 2)}</Text>
        {HOOK_OWNERS.map((k) => (
          <Text key={k} color="gray">
            {' '.repeat(Math.max(0, colWidths[k] - 2 - displayWidth(hookOwnerShort(k))))}
            <Text color={HOOK_COLORS[k]}>■</Text> {hookOwnerShort(k)}
          </Text>
        ))}
      </Box>
      {hooks.agents.map((a) => {
        const segs = hookBar(a.owners, a.total, max, BAR_WIDTH);
        const used = segs.reduce((n, x) => n + x.cells, 0);
        return (
          <Box key={a.name}>
            <Text>{padDisplay(a.name, nameWidth)}</Text>
            <Text bold>{String(a.total).padStart(3)}</Text>
            <Text>  </Text>
            {segs.map((x) => (
              <Text key={x.key} color={HOOK_COLORS[x.key]}>{'█'.repeat(x.cells)}</Text>
            ))}
            <Text>{' '.repeat(BAR_WIDTH - used)}  </Text>
            {HOOK_OWNERS.map((k) => (
              <Text key={k} color={a.owners[k] ? undefined : 'gray'}>{padStartDisplay(a.owners[k] ? String(a.owners[k]) : '–', colWidths[k])}</Text>
            ))}
          </Box>
        );
      })}
      {hooks.blackBoxes > 0 && (
        <Text>
          <Text color="yellow">⚠</Text> <Text color="gray">{hookBoxesLine(hooks.blackBoxes)}</Text>
        </Text>
      )}
    </Box>
  );
}

type StageState = { status: 'pending' | 'running' | 'done'; count?: number; done?: number; total?: number };

export interface AppProps {
  categories: Category[];
  /** Starts the scan and reports progress. */
  scan: (onEvent: (e: ScanEvent) => void) => Promise<ScanResult>;
  /** Filters findings for display (severity threshold). */
  filter: (f: Finding[]) => Finding[];
  interactive: boolean;
  onDone: (result: ScanResult | undefined, error?: Error) => void;
  /** Opens the HTML report (key o). */
  onOpenReport?: (file: string) => void;
  /** Hover, click and wheel (needs the alternate screen, so the frame starts at the top). */
  mouse?: boolean;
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

function Row({ f, selected, hover, boxRef }: { f: Finding; selected: boolean; hover?: boolean; boxRef?: (el: DOMElement | null) => void }) {
  const tag = statusTag(f);
  const muted = f.status === 'accepted' || f.status === 'ignored';
  return (
    <Box ref={boxRef} backgroundColor={hover && !selected ? '#2a2f3a' : undefined}>
    <Text wrap="truncate-end">
      <Text color="cyan">{selected ? '❯ ' : hover ? '› ' : '  '}</Text>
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
    </Box>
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

export function App({ categories, scan, filter, interactive, onDone, onOpenReport, mouse = false }: AppProps) {
  const { exit } = useApp();
  const [agents, setAgents] = useState<string[] | undefined>();
  const [tools, setTools] = useState<string[]>([]);
  const [stages, setStages] = useState<Record<string, StageState>>(() => Object.fromEntries(categories.map((c) => [c, { status: 'pending' }])));
  const [result, setResult] = useState<ScanResult | undefined>();
  const [error, setError] = useState<Error | undefined>();
  const [cursor, setCursor] = useState(0);
  const [open, setOpen] = useState(true);

  const [top, setTop] = useState(0);
  const [catFilter, setCatFilter] = useState<Category | undefined>();
  const [hoverRow, setHoverRow] = useState<number | undefined>();
  const [hoverCard, setHoverCard] = useState<Category | undefined>();
  const [hoverReport, setHoverReport] = useState(false);
  const all = useMemo(() => (result ? filter(result.findings) : []), [result, filter]);
  const findings = useMemo(() => (catFilter ? all.filter((f) => f.category === catFilter) : all), [all, catFilter]);
  const rowEls = useRef(new Map<number, DOMElement | null>());
  const cardEls = useRef(new Map<Category, DOMElement | null>());
  const reportEl = useRef<DOMElement | null>(null);
  // Keep the live frame shorter than the terminal: taller frames force full-screen redraws.
  const windowSize = Math.max(3, Math.min(10, (process.stdout.rows || 30) - 42));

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
      // With the mouse on, a report split across reads starts with a lone ESC that Ink reports
      // as the Escape key: quit only on q or Ctrl+C then.
      if (input === 'q' || (key.escape && !mouse) || (key.ctrl && input === 'c')) {
        onDone(result);
        exit();
      } else if (key.upArrow || input === 'k') setCursor((c) => Math.max(0, c - 1));
      else if (key.downArrow || input === 'j') setCursor((c) => Math.min(findings.length - 1, c + 1));
      else if (key.return || input === ' ') setOpen((o) => !o);
      else if (input === 'o' && result?.reportFile) onOpenReport?.(result.reportFile);
    },
    { isActive: interactive && !!result && (findings.length > 0 || !!result.reportFile) },
  );

  const onMouse = (e: MouseEvent) => {
    if (!result) return;
    const row = [...rowEls.current].find(([, el]) => hit(el, e.x, e.y))?.[0];
    const card = [...cardEls.current].find(([, el]) => hit(el, e.x, e.y))?.[0];
    const onReport = hit(reportEl.current, e.x, e.y);
    if (e.type === 'move') {
      setHoverRow(row);
      setHoverCard(card);
      setHoverReport(onReport);
    } else if (e.type === 'down' && e.button === 0) {
      if (row !== undefined) {
        if (row === cursor) setOpen((o) => !o);
        else {
          setCursor(row);
          setOpen(true);
        }
      } else if (card) {
        setCatFilter((c) => (c === card ? undefined : card));
        setCursor(0);
        setTop(0);
      } else if (onReport && result.reportFile) onOpenReport?.(result.reportFile);
    } else if (e.type === 'wheel-up') setCursor((c) => Math.max(0, c - 1));
    else if (e.type === 'wheel-down') setCursor((c) => Math.min(findings.length - 1, c + 1));
  };
  useMouse(mouse && interactive && !!result, onMouse);

  // Scroll only as far as needed to keep the cursor in view, so a clicked row stays under the pointer.
  const maxStart = Math.max(0, findings.length - windowSize);
  const start = Math.min(maxStart, cursor < top ? cursor : cursor >= top + windowSize ? cursor - windowSize + 1 : top);
  useEffect(() => {
    if (start !== top) setTop(start);
  }, [start, top]);
  const visible = findings.slice(start, start + windowSize);
  const selected = findings[cursor];

  return (
    <Box flexDirection="column" paddingY={1}>
      <Text>
        🌶️ <Text bold>malax</Text> <Text color="gray">— {tr('ui.header', 'agent security checkup')}</Text>
      </Text>
      <Text color="gray">
        {tr('ui.agents', 'Agents')}: {agents === undefined ? tr('ui.detecting', 'detecting…') : agents.length > 0 ? agents.join(', ') : tr('ui.noneFound', 'none found')}
        {tools.length > 0 && ` · ${tr('ui.addons', 'Add-ons')}: ${tools.join(', ')}`}
      </Text>
      {!result && (
        <Box marginTop={1}>
          {!error && (
            <Mascot
              state={stages.traces?.status === 'running' ? 'busy' : 'scan'}
              flare={Object.values(stages).reduce((n, st) => n + (st.count ?? 0), 0)}
              animate={!process.env.MALAX_NO_ANIMATION}
            />
          )}
          <Box flexDirection="column" marginLeft={2} marginTop={3}>
            <Text color="gray" italic>
              {scanQuip(categories.find((c) => stages[c]?.status === 'running'))}
            </Text>
            <Box flexDirection="column" marginTop={1}>
              {categories.map((c) => (
                <Stage key={c} category={c} state={stages[c]!} />
              ))}
            </Box>
          </Box>
        </Box>
      )}

      {error && (
        <Box marginTop={1}>
          <Text color="red">✖ {error.message}</Text>
        </Box>
      )}

      {result && (
        <Box flexDirection="column" marginTop={1}>
          <Dashboard
            result={result}
            categories={categories}
            findings={all}
            columns={process.stdout.columns || 100}
            mouse={mouse ? { hover: hoverCard, active: catFilter, cardRef: (c, el) => cardEls.current.set(c, el) } : undefined}
          />
          <Box marginTop={1}>
            <HookPanel hooks={result.hooks} />
          </Box>
          {stateSummary(result).length > 0 && <Text color="gray">{stateSummary(result).join(' · ')}</Text>}
          {result.reportError && <Text color="yellow">⚠ {result.reportError}</Text>}
          {result.reportFile && (
            <Box ref={reportEl} alignSelf="flex-start">
              <Text underline={hoverReport}>
                📄 {reportLine(result.reportFile)}
                <Text color="gray">{'  '}{interactive ? tr('ui.openHintKey', '(click, or press o)') : tr('ui.openHintClick', '(click to open)')}</Text>
              </Text>
            </Box>
          )}
          {findings.length === 0 ? (
            <Text color="green">{tr('ui.noFindings', 'No findings.')} 🌶️</Text>
          ) : !interactive ? (
            <Box marginTop={1}>
              <FixFirst findings={findings} width={process.stdout.columns || 100} />
            </Box>
          ) : (
            <Box flexDirection="column" marginTop={1}>
              {start > 0 && <Text color="gray">  {tr('ui.more.up', '↑ {count} more', { count: start })}</Text>}
              {visible.map((f, i) => (
                <Row key={f.id} f={f} selected={start + i === cursor} hover={hoverRow === start + i} boxRef={(el) => rowEls.current.set(start + i, el)} />
              ))}
              {start + windowSize < findings.length && <Text color="gray">  {tr('ui.more.down', '↓ {count} more', { count: findings.length - start - windowSize })}</Text>}
              {open && selected && <Details f={selected} />}
              <Text color="gray">{'\n'}{mouse ? tr('ui.keysMouse', '↑↓ or wheel select · click or enter details · click a card to filter · o report · q quit') : result.reportFile ? tr('ui.keysReport', '↑↓ select · enter details · o open report · q quit') : tr('ui.keys', '↑↓ select · enter details · q quit')}</Text>
            </Box>
          )}
          {result.errors.length > 0 && <Text color="yellow">{tr('ui.ruleErrors', '{count} rule error(s) — run with --json for details', { count: result.errors.length })}</Text>}
        </Box>
      )}
    </Box>
  );
}
