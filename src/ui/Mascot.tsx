import React, { useEffect, useRef, useState } from 'react';
import { Box, Text } from 'ink';

/**
 * Malax, a short-tempered little chili pepper. 28 × 16 cells of ASCII in four moods:
 *   angry: found a threat, brows down, shaking, steam and "!!"
 *   scan:  a scanline sweeps across, eyes in brackets
 *   busy:  eyes squint, sweat, speed lines, a spinner
 *   rest:  eyes closed, breathing, z z Z
 */

export type MascotState = 'angry' | 'scan' | 'busy' | 'rest';
export const MASCOT_STATES: MascotState[] = ['angry', 'scan', 'busy', 'rest'];
export const MASCOT_W = 28;
export const MASCOT_H = 16;

/** Index 0 is "no color". */
const PALETTE = ['#101217', '#ff483e', '#ff7960', '#b62539', '#b8f55a', '#62b938', '#fff4d9', '#5be7ff', '#ffbd50', '#b9a5ff'];

const BODY = String.raw`                 ,##
               .##'
          .++####++++.
        .##%++##++%%##.
       /##+..       %##\
       ##+           %##
       ##             ##
       ##%           %##
       +##%         %##/
       :####@@@@@@####/
      .+###@@@@@@###%'
     .+###@@@@####%'
   .+##########%*'
 ,+#######%*'
 '--~~'`.split('\n');

export type MascotCell = [ch: string, color: number];

/** One frame of a mood: MASCOT_H rows of MASCOT_W cells. */
export function mascotCells(state: MascotState, tick: number): MascotCell[][] {
  const t = tick % 24;
  const grid: MascotCell[][] = Array.from({ length: MASCOT_H }, () => Array.from({ length: MASCOT_W }, (): MascotCell => [' ', 0]));
  const put = (x: number, y: number, s: string, c: number) => {
    [...s].forEach((ch, i) => {
      const row = grid[y];
      if (row && x + i >= 0 && x + i < MASCOT_W) row[x + i] = [ch, c];
    });
  };
  const dx = state === 'angry' && t < 12 ? [0, -1, 0, 1, 0, 0][t % 6]! : 0;
  const breathe = state === 'rest' && t >= 6 && t < 18 ? 1 : 0;
  BODY.forEach((row, y) => {
    [...row].forEach((ch, x) => {
      if (ch === ' ') return;
      let c: number;
      if (y < 3 || (y === 3 && x >= 11 && x <= 19)) c = y < 2 || ch === '+' ? 4 : 5;
      else c = '+.:'.includes(ch) ? 2 : ch === '%' || x >= 22 || (y > 9 && x > row.length - 4) ? 3 : 1;
      put(x + dx, y + breathe, ch, c);
    });
  });
  const face = (y: number, s: string, c = 6) => put(15 + dx - Math.floor(s.length / 2), y + breathe, s, c);
  switch (state) {
    case 'angry':
      face(5, '\\     /', 8);
      face(6, '@   @');
      face(7, t < 12 ? '/M\\' : '^');
      put(2, 4, t % 6 < 3 ? '#' : '*', 8);
      put(24, 2 - Math.floor((t % 6) / 3), '!!', 8);
      put(4, 6, '~', 1);
      break;
    case 'scan': {
      face(6, t !== 21 ? '[ o   o ]' : '[ -   - ]');
      face(7, '_');
      const x = 3 + Math.min(t, 24 - t) * 2;
      for (let y = 3; y < 11; y++) put(x, y, y === 3 || y === 10 ? '+' : '|', 7);
      put(2, 6, '[', 7);
      put(26, 6, ']', 7);
      break;
    }
    case 'busy':
      face(6, t % 8 < 2 ? '>   <' : 'o   o');
      face(7, t % 4 < 2 ? 'o' : '-');
      put(24, 3 + Math.floor((t % 4) / 2), '\\', 7);
      put(25, 4 + Math.floor((t % 4) / 2), 'o', 7);
      for (let i = 0; i < 3; i++) put(2 + (i % 2) - ((t + i) % 3), 5 + i * 2, '---', 8);
      put(21, 11, `[${'|/-\\'[t % 4]}]`, 8);
      break;
    case 'rest':
      face(6, '-   -');
      face(7, t >= 6 && t < 18 ? 'o' : 'u');
      for (let i = 0; i < 3; i++) if (t > i * 5) put(23 + 2 * i, 3 - i - Math.floor(t / 12), i < 2 ? 'z' : 'Z', 9);
      break;
  }
  return grid;
}

/** Plain text of one frame (no color), e.g. for tests and `--plain` output. */
export function mascotText(state: MascotState, tick: number): string {
  return mascotCells(state, tick)
    .map((r) => r.map(([ch]) => ch).join('').trimEnd())
    .join('\n');
}

function Row({ cells }: { cells: MascotCell[] }) {
  const runs: MascotCell[] = [];
  for (const [ch, c] of cells) {
    const last = runs.at(-1);
    if (last && (last[1] === c || ch === ' ')) last[0] += ch;
    else runs.push([ch, c]);
  }
  return (
    <Text>
      {runs.map(([s, c], i) => (
        <Text key={i} color={c ? PALETTE[c] : undefined}>
          {s}
        </Text>
      ))}
    </Text>
  );
}

/**
 * The animated pepper. `state` picks the mood; `flare` (a counter) makes it angry for one
 * cycle each time it goes up, e.g. when the scan finds something.
 */
export function Mascot({ state, flare = 0, animate = true }: { state: MascotState; flare?: number; animate?: boolean }) {
  const [tick, setTick] = useState(animate ? 0 : 14);
  const angryUntil = useRef(-1);
  const lastFlare = useRef(flare);
  useEffect(() => {
    if (!animate) return;
    const id = setInterval(() => setTick((x) => x + 1), 120);
    return () => clearInterval(id);
  }, [animate]);
  if (flare > lastFlare.current) {
    lastFlare.current = flare;
    angryUntil.current = tick + 24;
  }
  const mood = tick < angryUntil.current ? 'angry' : state;
  return (
    <Box flexDirection="column" flexShrink={0} width={MASCOT_W}>
      {mascotCells(mood, tick).map((cells, i) => (
        <Row key={i} cells={cells} />
      ))}
    </Box>
  );
}
