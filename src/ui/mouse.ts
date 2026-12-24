import { useEffect, useRef } from 'react';
import { measureElement, useStdin, useStdout, type DOMElement } from 'ink';

/**
 * Mouse support for the TUI: xterm SGR mouse reporting (button, drag and motion), parsed from
 * stdin next to Ink's own key handling (Ink drops these sequences before useInput sees them).
 * Coordinates are 0-based cells of the live region, which starts at the top of the screen in
 * alternate-screen mode.
 */

export type MouseEvent = { type: 'move' | 'down' | 'up' | 'wheel-up' | 'wheel-down'; x: number; y: number; button: number };

// SGR: ESC [ < b ; x ; y (M | m)
const SGR = /\x1b\[<(\d+);(\d+);(\d+)([Mm])/g;

/**
 * A parser that keeps an unfinished report from the end of one chunk for the next: under a
 * stream of motion events terminals split reports across reads.
 */
export function mouseParser(): (chunk: string) => MouseEvent[] {
  let rest = '';
  return (chunk) => {
    const data = rest + chunk;
    const tail = /\x1b(?:\[(?:<[\d;]*)?)?$/.exec(data);
    rest = tail ? tail[0] : '';
    return parseMouse(tail ? data.slice(0, tail.index) : data);
  };
}

export function parseMouse(chunk: string): MouseEvent[] {
  const out: MouseEvent[] = [];
  for (const m of chunk.matchAll(SGR)) {
    const b = Number(m[1]);
    const x = Number(m[2]) - 1;
    const y = Number(m[3]) - 1;
    const release = m[4] === 'm';
    if (b & 64) out.push({ type: b & 1 ? 'wheel-down' : 'wheel-up', x, y, button: 0 });
    else if (b & 32) out.push({ type: 'move', x, y, button: b & 3 });
    else out.push({ type: release ? 'up' : 'down', x, y, button: b & 3 });
  }
  return out;
}

const ON = '\x1b[?1000h\x1b[?1003h\x1b[?1006h';
const OFF = '\x1b[?1006l\x1b[?1003l\x1b[?1000l';

/** Turns mouse reporting on while `active`, and calls `onEvent` for each event. */
export function useMouse(active: boolean, onEvent: (e: MouseEvent) => void): void {
  const { stdin } = useStdin();
  const { stdout } = useStdout();
  const handler = useRef(onEvent);
  handler.current = onEvent;
  useEffect(() => {
    if (!active) return;
    stdout.write(ON);
    const off = () => stdout.write(OFF);
    process.once('exit', off);
    const parse = mouseParser();
    const onData = (data: Buffer | string) => {
      for (const e of parse(String(data))) handler.current(e);
    };
    stdin.on('data', onData);
    return () => {
      stdin.off('data', onData);
      process.off('exit', off);
      off();
    };
  }, [active, stdin, stdout]);
}

/** Whether a cell is inside a rendered element. */
export function hit(el: DOMElement | null | undefined, x: number, y: number): boolean {
  if (!el) return false;
  const m = measureElement(el);
  return m.width > 0 && x >= m.x && x < m.x + m.width && y >= m.y && y < m.y + m.height;
}
