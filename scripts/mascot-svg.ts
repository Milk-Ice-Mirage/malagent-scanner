/**
 * Draws Malax for the README: docs/assets/malax.svg (animated, all four moods in turn) and
 * docs/assets/malax-moods.svg (the four moods side by side).  npx tsx scripts/mascot-svg.ts
 */
import { writeFileSync } from 'node:fs';
import { MASCOT_H, MASCOT_STATES, MASCOT_W, mascotCells, type MascotState } from '../src/ui/Mascot.js';

const PALETTE = ['', '#ff483e', '#ff7960', '#b62539', '#b8f55a', '#62b938', '#fff4d9', '#5be7ff', '#ffbd50', '#b9a5ff'];
const CW = 9.6; // cell width at 16px monospace
const LH = 19;
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function frame(state: MascotState, tick: number, dx = 0): string {
  return mascotCells(state, tick)
    .map((row, y) => {
      const runs: Array<[string, number, number]> = [];
      row.forEach(([ch, c], x) => {
        if (ch === ' ') return;
        const last = runs.at(-1);
        if (last && last[1] === c && last[2] + last[0].length === x) last[0] += ch;
        else runs.push([ch, c, x]);
      });
      return runs.map(([s, c, x]) => `<text x="${(dx + x * CW).toFixed(1)}" y="${(y + 1) * LH}" fill="${PALETTE[c]}">${esc(s)}</text>`).join('');
    })
    .join('');
}

const STYLE = `text{font:16px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre}`;
const W = MASCOT_W * CW + 24;
const H = MASCOT_H * LH + 16;

// Animated: every other tick of each mood, 0.24 s a frame.
const frames = MASCOT_STATES.flatMap((s) => Array.from({ length: 12 }, (_, i) => [s, i * 2] as const));
const step = 0.24;
const total = frames.length * step;
const anim = `${STYLE}.f{visibility:hidden;animation:show ${total.toFixed(2)}s steps(1) infinite}@keyframes show{0%{visibility:visible}${((100 / frames.length) * 1).toFixed(3)}%{visibility:hidden}100%{visibility:hidden}}`;
const groups = frames.map(([s, t], i) => `<g class="f" style="animation-delay:${(i * step).toFixed(2)}s">${frame(s, t, 12)}</g>`).join('');
writeFileSync(
  'docs/assets/malax.svg',
  `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Malax, the angry chili pepper"><style>${anim}</style><rect width="100%" height="100%" rx="12" fill="#101217"/><g transform="translate(0,4)">${groups}</g></svg>\n`,
);

// Static: the four moods with their names.
const LABEL: Record<MascotState, [string, string]> = { angry: ['ANGRY', '#ffbd50'], scan: ['SCAN', '#5be7ff'], busy: ['BUSY', '#ffbd50'], rest: ['REST', '#b9a5ff'] };
const TICK: Record<MascotState, number> = { angry: 2, scan: 6, busy: 3, rest: 14 };
const colW = MASCOT_W * CW + 16;
const sw = colW * 4 + 16;
const sh = MASCOT_H * LH + 56;
const cols = MASCOT_STATES.map(
  (s, i) =>
    `<g transform="translate(${8 + i * colW},8)">${frame(s, TICK[s], 8)}<text x="${(colW / 2).toFixed(1)}" y="${MASCOT_H * LH + 32}" fill="${LABEL[s][1]}" text-anchor="middle" style="font-weight:700;font-size:13px">${LABEL[s][0]}</text></g>` +
    (i ? `<line x1="${8 + i * colW}" y1="16" x2="${8 + i * colW}" y2="${sh - 16}" stroke="#2a2f3a"/>` : ''),
).join('');
writeFileSync(
  'docs/assets/malax-moods.svg',
  `<svg xmlns="http://www.w3.org/2000/svg" width="${sw}" height="${sh}" viewBox="0 0 ${sw} ${sh}" role="img" aria-label="Malax's four moods: angry, scan, busy and rest"><style>${STYLE}</style><rect width="100%" height="100%" rx="12" fill="#101217"/>${cols}</svg>\n`,
);
