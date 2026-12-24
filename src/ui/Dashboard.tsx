import React from 'react';
import { Box, Text, type DOMElement } from 'ink';
import type { Category, Finding } from '../types.js';
import type { ScanResult } from '../engine.js';
import { grade, score, type Grade } from '../score.js';
import { tr } from '../i18n/index.js';
import { catLabel, displayWidth, gradeLabel, padDisplay, sevLabel, stageLabel } from '../report/labels.js';

/**
 * The scan result as a dashboard: a gauge with the overall score, a card per category with
 * its own score, a row of counts, and the one finding to fix first.
 */

export const GRADE_COLOR: Record<Grade, string> = { good: 'green', attention: 'yellow', risk: 'red' };
const SEV_COLOR = { high: 'red', medium: 'yellow', low: 'cyan' } as const;

// ---------------------------------------------------------------------------
// Gauge
// ---------------------------------------------------------------------------

/** 3-row block digits. */
const DIGITS: Record<string, [string, string, string]> = {
  '0': ['█▀█', '█ █', '▀▀▀'],
  '1': ['▀█ ', ' █ ', '▀▀▀'],
  '2': ['▀▀█', '█▀▀', '▀▀▀'],
  '3': ['▀▀█', ' ▀█', '▀▀▀'],
  '4': ['█ █', '▀▀█', '  ▀'],
  '5': ['█▀▀', '▀▀█', '▀▀▀'],
  '6': ['█▀▀', '█▀█', '▀▀▀'],
  '7': ['▀▀█', '  █', '  ▀'],
  '8': ['█▀█', '█▀█', '▀▀▀'],
  '9': ['█▀█', '▀▀█', '▀▀▀'],
};

export function bigNumber(n: number): [string, string, string] {
  const ds = String(n).split('').map((d) => DIGITS[d]!);
  return [0, 1, 2].map((r) => ds.map((d) => d[r]).join(' ')) as [string, string, string];
}

type Cell = { ch: string; color?: string; bold?: boolean; dim?: boolean };

const GAUGE_W = 27;
const GAUGE_H = 13;
const TICKS = 46;

/** Tick marks on a 270° arc, open at the bottom; the share of `score` filled in. */
export function gaugeGrid(value: number, color: string, label: string): Cell[][] {
  const grid: Cell[][] = Array.from({ length: GAUGE_H }, () => Array.from({ length: GAUGE_W }, () => ({ ch: ' ' })));
  const cx = (GAUGE_W - 1) / 2;
  const cy = 6;
  const rx = 12.4;
  const ry = 6;
  const filled = Math.round((TICKS * value) / 100);
  for (let i = 0; i < TICKS; i++) {
    const deg = 225 - (270 * i) / (TICKS - 1);
    const t = (deg * Math.PI) / 180;
    const x = Math.round(cx + rx * Math.cos(t));
    const y = Math.round(cy - ry * Math.sin(t));
    if (y < 0 || y >= GAUGE_H || x < 0 || x >= GAUGE_W) continue;
    // The tick points at the center: pick the stroke closest to that direction on screen.
    const a = ((Math.atan2(ry * Math.sin(t), rx * Math.cos(t) * 0.5) * 180) / Math.PI + 180) % 180;
    const ch = a < 22.5 || a >= 157.5 ? '━' : a < 67.5 ? '╱' : a < 112.5 ? '┃' : '╲';
    if (grid[y]![x]!.ch !== ' ' && i >= filled) continue; // two ticks in one cell: keep the filled one
    grid[y]![x] = i < filled ? { ch, color } : { ch, color: 'gray', dim: true };
  }
  const num = bigNumber(value);
  num.forEach((row, r) => {
    const x0 = Math.round(cx - displayWidth(row) / 2 + 0.5);
    [...row].forEach((ch, i) => {
      if (ch !== ' ') grid[5 + r]![x0 + i] = { ch, bold: true };
    });
  });
  const lx = Math.max(0, Math.round(cx - displayWidth(label) / 2 + 0.5));
  // Wide characters take two cells: write the label as one cell and blank the ones it covers.
  const row = grid[10]!;
  let x = lx;
  for (const ch of label) {
    const w = displayWidth(ch);
    if (x + w > GAUGE_W) break;
    row[x] = { ch, color };
    for (let k = 1; k < w; k++) row[x + k] = { ch: '' };
    x += w;
  }
  return grid;
}

function GridRow({ cells }: { cells: Cell[] }) {
  const runs: Cell[] = [];
  for (const c of cells) {
    const last = runs.at(-1);
    if (last && last.color === c.color && last.bold === c.bold && last.dim === c.dim) last.ch += c.ch;
    else runs.push({ ...c });
  }
  return (
    <Text>
      {runs.map((r, i) => (
        <Text key={i} color={r.color} bold={r.bold} dimColor={r.dim}>
          {r.ch}
        </Text>
      ))}
    </Text>
  );
}

function Gauge({ value }: { value: number }) {
  const g = grade(value);
  const grid = gaugeGrid(value, GRADE_COLOR[g], gradeLabel(g));
  return (
    <Box borderStyle="round" borderColor="gray" paddingX={1} flexDirection="column" flexShrink={0}>
      {grid.map((cells, i) => (
        <GridRow key={i} cells={cells} />
      ))}
    </Box>
  );
}

// ---------------------------------------------------------------------------
// Category cards
// ---------------------------------------------------------------------------


export interface CategoryScore {
  category: Category;
  scanned: boolean;
  score: number;
  open: number;
}

export function categoryScores(result: ScanResult, categories: Category[], findings: Finding[]): CategoryScore[] {
  return (['hooks', 'mcp', 'plugins', 'perms', 'vulns', 'traces'] as Category[]).map((c) => {
    const fs = findings.filter((f) => f.category === c);
    return { category: c, scanned: categories.includes(c), score: score(fs), open: fs.filter((f) => f.status !== 'accepted' && f.status !== 'ignored').length };
  });
}

export interface CardMouse {
  /** Category under the pointer. */
  hover?: Category;
  /** Category the list is filtered to. */
  active?: Category;
  /** Receives each card's element, for hit-testing. */
  cardRef?: (c: Category, el: DOMElement | null) => void;
}

function Card({ s, width, mouse }: { s: CategoryScore; width: number; mouse?: CardMouse }) {
  const inner = width - 4;
  const color = s.scanned ? GRADE_COLOR[grade(s.score)] : 'gray';
  const num = s.scanned ? String(s.score) : '—';
  const head = stageLabel(s.category);
  const barW = Math.max(4, inner - 5);
  const fill = s.scanned ? Math.round((barW * s.score) / 100) : 0;
  const active = mouse?.active === s.category;
  const hover = mouse?.hover === s.category;
  const base = !s.scanned ? tr('ui.card.skipped', 'not scanned') : s.open === 0 ? tr('ui.card.clean', 'clean') : tr('ui.card.open', '{count} open', { count: s.open });
  const note = active ? `${base} · ${tr('ui.card.filtered', 'showing only these')}` : hover && s.open > 0 ? `${base} · ${tr('ui.card.click', 'click to show only these')}` : base;
  return (
    <Box ref={(el) => mouse?.cardRef?.(s.category, el)} borderStyle={active ? 'bold' : 'round'} borderColor={active ? 'cyan' : hover ? 'white' : 'gray'} paddingX={1} flexDirection="column" width={width} flexShrink={0}>
      <Text>
        <Text bold>{padDisplay(head, inner - displayWidth(num))}</Text>
        <Text color={color} bold>
          {num}
        </Text>
      </Text>
      <Text>
        <Text color={color}>{'━'.repeat(fill)}</Text>
        <Text color="gray" dimColor>
          {'━'.repeat(barW - fill)}
        </Text>
        <Text color="gray">{padDisplay('', inner - barW)}</Text>
      </Text>
      <Text color={active ? 'cyan' : 'gray'} wrap="truncate-end">
        {note}
      </Text>
    </Box>
  );
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

export function Dashboard({ result, categories, findings, columns, mouse }: { result: ScanResult; categories: Category[]; findings: Finding[]; columns: number; mouse?: CardMouse }) {
  const scores = categoryScores(result, categories, findings);
  const total = Math.min(columns - 1, 112);
  const gaugeW = GAUGE_W + 4;
  const wide = total >= gaugeW + 2 * 24;
  const cardW = wide ? Math.floor((total - gaugeW) / 2) : Math.max(24, Math.floor(total / 2));
  const rows = [0, 2, 4].map((i) => scores.slice(i, i + 2));
  const cards = (
    <Box flexDirection="column">
      {rows.map((r, i) => (
        <Box key={i}>
          {r.map((s) => (
            <Card key={s.category} s={s} width={cardW} mouse={mouse} />
          ))}
        </Box>
      ))}
    </Box>
  );
  return (
    <Box flexDirection="column">
      {wide ? (
        <Box>
          <Gauge value={result.score} />
          {cards}
        </Box>
      ) : (
        <>
          <Gauge value={result.score} />
          {cards}
        </>
      )}
      <Stats result={result} findings={findings} />
    </Box>
  );
}

function Stats({ result, findings }: { result: ScanResult; findings: Finding[] }) {
  const open = findings.filter((f) => f.status !== 'accepted' && f.status !== 'ignored').length;
  const hooks = result.hooks?.agents.reduce((n, a) => n + a.total, 0) ?? 0;
  const items: Array<[string, number, string]> = [
    ['●', open, tr('ui.stat.open', 'open findings')],
    ['●', hooks, tr('ui.stat.hooks', 'hooks')],
    ['●', result.hooks?.blackBoxes ?? 0, tr('ui.stat.boxes', 'black boxes')],
    ['●', result.stats.traceFiles, tr('ui.stat.traces', 'trace files')],
  ];
  return (
    <Box paddingX={1}>
      {items.map(([icon, n, label], i) => (
        <Text key={label}>
          {i > 0 && '   '}
          <Text color="gray">{icon} </Text>
          <Text bold>{n.toLocaleString('en-US')}</Text>
          <Text color="gray"> {label}</Text>
        </Text>
      ))}
    </Box>
  );
}

/** The most severe open finding, with why and how to fix it. */
export function FixFirst({ findings, width }: { findings: Finding[]; width: number }) {
  const f = findings.find((x) => x.status !== 'accepted' && x.status !== 'ignored');
  if (!f) return null;
  return (
    <Box borderStyle="round" borderColor="gray" paddingX={1} flexDirection="column" width={Math.min(width - 1, 112)}>
      <Text bold>{tr('ui.fixFirst', 'Fix this first')}</Text>
      <Text>
        <Text color={SEV_COLOR[f.severity]}>■ {sevLabel(f.severity)}</Text>
        <Text color="gray">
          {' · '}
          {catLabel(f.category)}
          {f.occurrences > 1 ? ` · ×${f.occurrences}` : ''}
          {' · '}
          {f.id}
        </Text>
      </Text>
      <Text bold>{f.title}</Text>
      <Text color="gray" wrap="truncate-end">
        {f.location}
      </Text>
      <Text wrap="wrap">{f.why}</Text>
      <Text wrap="wrap">
        <Text color="green">{tr('ui.fix', 'Fix')} </Text>
        {f.fix}
      </Text>
    </Box>
  );
}
