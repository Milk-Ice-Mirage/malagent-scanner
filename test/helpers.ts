import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

/** Fake credentials, assembled at runtime so the repo never contains token-shaped strings. */
export const FAKE = {
  anthropic: ['sk', 'ant', 'api03', 'A1b2'.repeat(22)].join('-'),
  github: ['ghp', 'Z9y8'.repeat(9)].join('_'),
  aws: 'AKIA' + 'Q'.repeat(16),
  /** A random-looking value with no known prefix. */
  random: ['Qm9w', '7XcL', '2vRk', '8TnZ', '4pYs', '6dJh'].join(''),
};

export async function tempDir(prefix = 'malax-test-'): Promise<string> {
  return mkdtemp(join(tmpdir(), prefix));
}

/** Write a tree of files: { 'a/b.json': {...} | 'text' }. */
export async function writeTree(root: string, files: Record<string, unknown>): Promise<void> {
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    await mkdir(dirname(p), { recursive: true });
    await writeFile(p, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  }
}
