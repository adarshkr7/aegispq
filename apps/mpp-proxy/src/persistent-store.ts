import fs from 'node:fs';
import path from 'node:path';
import { Store } from '@stellar/mpp/channel/server';

type JsonRecord = Record<string, unknown>;

export interface FileAtomicStoreOptions {
  lockTimeoutMs?: number;
  lockStaleMs?: number;
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Cross-process file-backed atomic key-value store implementing mppx `Store` (`get`, `put`, `delete`, `update`).
 * Serializes updates across concurrent Node processes via exclusive `.lock` creation (`wx`),
 * flushes temp writes with `fsyncSync` before `renameSync`, and persists vouchers/challenges safely across restarts.
 */
export function createFileAtomicStore(
  filePath: string,
  opts: FileAtomicStoreOptions = {},
): ReturnType<typeof Store.memory> {
  const absPath = path.resolve(filePath);
  const lockPath = `${absPath}.lock`;
  const lockTimeoutMs = opts.lockTimeoutMs ?? 10_000;
  const lockStaleMs = opts.lockStaleMs ?? 30_000;
  fs.mkdirSync(path.dirname(absPath), { recursive: true });

  let mutex: Promise<void> = Promise.resolve();

  function loadMap(): JsonRecord {
    if (!fs.existsSync(absPath)) {
      return {};
    }
    const raw = fs.readFileSync(absPath, 'utf8').trim();
    if (!raw) {
      return {};
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`Corrupted MPP state file at ${absPath}`);
    }
    return parsed as JsonRecord;
  }

  function saveMap(data: JsonRecord): void {
    const tmpPath = `${absPath}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}`;
    const payload = Buffer.from(JSON.stringify(data, null, 2), 'utf8');
    const fd = fs.openSync(tmpPath, 'w', 0o600);
    try {
      let written = 0;
      while (written < payload.length) {
        written += fs.writeSync(fd, payload, written, payload.length - written);
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, absPath);
    try {
      const dirFd = fs.openSync(path.dirname(absPath), 'r');
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    } catch {
      // Directory fsync is unsupported on some platforms/filesystems (e.g. Windows NTFS).
    }
  }

  function cloneJson<T>(val: T): T {
    return val === undefined ? val : (JSON.parse(JSON.stringify(val)) as T);
  }

  async function acquireFileLock(): Promise<void> {
    const deadline = Date.now() + lockTimeoutMs;
    while (true) {
      try {
        const lockFd = fs.openSync(lockPath, 'wx', 0o600);
        try {
          fs.writeSync(lockFd, `${process.pid}:${Date.now()}\n`);
        } finally {
          fs.closeSync(lockFd);
        }
        return;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== 'EEXIST') {
          throw err;
        }
        try {
          const st = fs.statSync(lockPath);
          if (Date.now() - st.mtimeMs > lockStaleMs) {
            fs.unlinkSync(lockPath);
            continue;
          }
        } catch {
          // Lock vanished concurrently; retry immediately.
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for MPP store lock at ${lockPath}`);
        }
        await sleepMs(8 + Math.floor(Math.random() * 15));
      }
    }
  }

  function releaseFileLock(): void {
    try {
      fs.unlinkSync(lockPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
  }

  function runSerialized<T>(op: () => T): Promise<T> {
    const next = mutex.then(async () => {
      await acquireFileLock();
      try {
        return op();
      } finally {
        releaseFileLock();
      }
    });
    mutex = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  return Store.from({
    async get<key extends string>(k: key) {
      return runSerialized(() => {
        const map = loadMap();
        return k in map ? cloneJson(map[k]) : null;
      });
    },
    async put<key extends string>(k: key, value: unknown) {
      return runSerialized(() => {
        const map = loadMap();
        map[k] = cloneJson(value);
        saveMap(map);
      });
    },
    async delete<key extends string>(k: key) {
      return runSerialized(() => {
        const map = loadMap();
        if (k in map) {
          delete map[k];
          saveMap(map);
        }
      });
    },
    async update<key extends string, result>(
      k: key,
      fn: (current: unknown | null) =>
        | { op: 'noop'; result: result }
        | { op: 'set'; value: unknown; result: result }
        | { op: 'delete'; result: result },
    ): Promise<result> {
      return runSerialized(() => {
        const map = loadMap();
        const cur = k in map ? cloneJson(map[k]) : null;
        const change = fn(cur);
        if (change.op === 'set') {
          map[k] = cloneJson(change.value);
          saveMap(map);
        } else if (change.op === 'delete') {
          if (k in map) {
            delete map[k];
            saveMap(map);
          }
        }
        return change.result;
      });
    },
  }) as ReturnType<typeof Store.memory>;
}
