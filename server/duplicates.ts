import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { DuplicateGroup, DuplicateStatus } from '../src/shared/types.ts';
import { isVirtualPath } from './mounts.ts';
import type { PrivacyRedactor } from './redactor.ts';

const PARTIAL_CHUNK = 64 * 1024;

async function hashPartial(filePath: string, size: number): Promise<string> {
  const fh = await fs.promises.open(filePath, 'r');
  try {
    const hash = crypto.createHash('sha256');
    const len = Math.min(PARTIAL_CHUNK, size);
    const buf = Buffer.allocUnsafe(len);
    await fh.read(buf, 0, len, 0);
    hash.update(buf);
    if (size > PARTIAL_CHUNK) {
      const tailLen = Math.min(PARTIAL_CHUNK, size - PARTIAL_CHUNK);
      const tailBuf = Buffer.allocUnsafe(tailLen);
      await fh.read(tailBuf, 0, tailLen, size - tailLen);
      hash.update(tailBuf);
    }
    return hash.digest('hex');
  } finally {
    await fh.close();
  }
}

function hashFull(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

/**
 * Opt-in read-only two-stage duplicate candidate finder:
 * 1) Group regular files by exact byte size (>= threshold)
 * 2) Hash first+last 64 KiB only for size collisions
 * 3) Stream full SHA-256 only for partial-hash collisions
 * Strictly skips sensitive paths to protect user credentials and private keys.
 */
export class DuplicateScanner {
  public status: DuplicateStatus = {
    running: false,
    done: false,
    cancelled: false,
    phase: 'idle',
    root_path: '',
    min_bytes: 1024 * 1024,
    candidates_found: 0,
    files_hashed: 0,
    groups_found: 0,
    reclaimable_total: 0,
    skipped_sensitive: 0,
    skipped_unreadable: 0,
    elapsed_s: 0,
    error: null,
    groups: [],
  };

  private cancelId = 0;

  cancel(): void {
    this.cancelId += 1;
    this.status.running = false;
    this.status.cancelled = true;
    this.status.phase = 'cancelled';
  }

  start(rootPath: string, minBytes: number, redactor: PrivacyRedactor, crossFs = false): void {
    this.cancelId += 1;
    const jobId = this.cancelId;
    const safeMin = Math.max(1024, Math.floor(minBytes || 1024 * 1024));
    this.status = {
      running: true,
      done: false,
      cancelled: false,
      phase: 'grouping by exact size',
      root_path: rootPath,
      min_bytes: safeMin,
      candidates_found: 0,
      files_hashed: 0,
      groups_found: 0,
      reclaimable_total: 0,
      skipped_sensitive: 0,
      skipped_unreadable: 0,
      elapsed_s: 0,
      error: null,
      groups: [],
    };
    void this.run(jobId, rootPath, safeMin, redactor, crossFs);
  }

  private async run(
    jobId: number,
    rootPath: string,
    minBytes: number,
    redactor: PrivacyRedactor,
    crossFs: boolean
  ): Promise<void> {
    const startMs = Date.now();
    try {
      const rootStat = await fs.promises.stat(rootPath);
      const rootDev = rootStat.dev;
      const seenInodes = new Set<string>();
      const sizeBuckets = new Map<number, string[]>();
      const stack = [rootPath];
      let steps = 0;

      while (stack.length > 0) {
        if (this.cancelId !== jobId) return;
        steps += 1;
        if (steps % 200 === 0) await new Promise<void>((r) => setImmediate(r));
        const dir = stack.pop()!;
        let entries: fs.Dirent[];
        try {
          entries = await fs.promises.readdir(dir, { withFileTypes: true });
        } catch {
          this.status.skipped_unreadable += 1;
          continue;
        }
        for (const entry of entries) {
          const full = path.join(dir, entry.name);
          if (entry.isSymbolicLink()) continue;
          let st: fs.Stats;
          try {
            st = await fs.promises.lstat(full);
          } catch {
            this.status.skipped_unreadable += 1;
            continue;
          }
          if (st.isDirectory()) {
            if (isVirtualPath(full)) continue;
            if (!crossFs && st.dev !== rootDev) continue;
            stack.push(full);
          } else if (st.isFile() && st.size >= minBytes) {
            if (redactor.isSensitivePath(full)) {
              this.status.skipped_sensitive += 1;
              continue;
            }
            if (st.nlink > 1) {
              const key = `${st.dev}:${st.ino}`;
              if (seenInodes.has(key)) continue;
              seenInodes.add(key);
            }
            const bucket = sizeBuckets.get(st.size);
            if (bucket) bucket.push(full);
            else sizeBuckets.set(st.size, [full]);
          }
        }
      }

      const candidateBuckets = Array.from(sizeBuckets.entries()).filter(([, paths]) => paths.length > 1);
      this.status.candidates_found = candidateBuckets.reduce((acc, [, ps]) => acc + ps.length, 0);
      this.status.phase = 'hashing partial headers & tails';

      const partialBuckets = new Map<string, { size: number; paths: string[] }>();
      for (const [size, paths] of candidateBuckets) {
        if (this.cancelId !== jobId) return;
        for (const p of paths) {
          try {
            const ph = await hashPartial(p, size);
            this.status.files_hashed += 1;
            const key = `${size}:${ph}`;
            const bucket = partialBuckets.get(key);
            if (bucket) bucket.paths.push(p);
            else partialBuckets.set(key, { size, paths: [p] });
          } catch {
            this.status.skipped_unreadable += 1;
          }
        }
        this.status.elapsed_s = Number(((Date.now() - startMs) / 1000).toFixed(2));
      }

      this.status.phase = 'verifying full SHA-256';
      const fullBuckets = new Map<string, { size: number; hash: string; paths: string[] }>();
      for (const { size, paths } of partialBuckets.values()) {
        if (paths.length < 2) continue;
        if (this.cancelId !== jobId) return;
        for (const p of paths) {
          try {
            const fh = await hashFull(p);
            this.status.files_hashed += 1;
            const key = `${size}:${fh}`;
            const bucket = fullBuckets.get(key);
            if (bucket) bucket.paths.push(p);
            else fullBuckets.set(key, { size, hash: fh, paths: [p] });
          } catch {
            this.status.skipped_unreadable += 1;
          }
        }
        this.status.elapsed_s = Number(((Date.now() - startMs) / 1000).toFixed(2));
      }

      const groups: DuplicateGroup[] = [];
      let reclaimableTotal = 0;
      for (const { size, hash, paths } of fullBuckets.values()) {
        if (paths.length < 2) continue;
        const reclaimable = size * (paths.length - 1);
        reclaimableTotal += reclaimable;
        groups.push({ hash: hash.slice(0, 16), size, count: paths.length, reclaimable, paths: paths.sort() });
      }
      groups.sort((a, b) => b.reclaimable - a.reclaimable);

      this.status = {
        ...this.status,
        running: false,
        done: true,
        phase: 'complete',
        groups_found: groups.length,
        reclaimable_total: reclaimableTotal,
        elapsed_s: Number(((Date.now() - startMs) / 1000).toFixed(2)),
        groups: groups.slice(0, 150),
      };
    } catch (err) {
      if (this.cancelId === jobId) {
        this.status.running = false;
        this.status.error = err instanceof Error ? err.message : 'Duplicate scan failed';
      }
    }
  }
}
