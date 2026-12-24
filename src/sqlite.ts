import { closeSync, openSync, readSync } from 'node:fs';

export type SqliteModule = typeof import('node:sqlite');
let sqliteModule: Promise<SqliteModule | undefined> | undefined;

/** node:sqlite, loaded on first use with its experimental warning silenced (it would garble the TUI). */
export function loadSqlite(): Promise<SqliteModule | undefined> {
  sqliteModule ??= (async () => {
    const emit = process.emitWarning;
    process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
      const text = typeof warning === 'string' ? warning : warning.message;
      if (/SQLite/i.test(text)) return;
      return (emit as (...a: unknown[]) => void).call(process, warning, ...rest);
    }) as typeof process.emitWarning;
    try {
      // Built at runtime: bundlers strip the node: prefix, and node:sqlite only exists with it.
      const specifier = ['node', 'sqlite'].join(':');
      return (await import(specifier)) as SqliteModule;
    } catch {
      return undefined;
    } finally {
      process.emitWarning = emit;
    }
  })();
  return sqliteModule;
}

const SQLITE_MAGIC = Buffer.from('SQLite format 3\0', 'latin1');

/**
 * Whether a file is a SQLite database: by extension, or by its 16-byte header for
 * files without one (Git AI keeps `metrics-db`, `bash-checkpoints-db`, …).
 */
export function isSqliteFile(file: string): boolean {
  if (/\.(?:sqlite3?|db)$/.test(file)) return true;
  if (/-(?:wal|shm|journal)$/.test(file)) return false;
  let fd: number | undefined;
  try {
    fd = openSync(file, 'r');
    const head = Buffer.alloc(16);
    return readSync(fd, head, 0, 16, 0) === 16 && head.equals(SQLITE_MAGIC);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}
