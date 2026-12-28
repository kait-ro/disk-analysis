import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  AgeBucket,
  ArtifactEntry,
  BrokenSymlinkEntry,
  DeletedOpenEntry,
  EmptyDirEntry,
  EntryKind,
  ExtensionEntry,
  FileEntry,
  RecentDirEntry,
  ScanPayload,
  ScanProgress,
  SignalEntry,
  TreeNode,
} from '../src/shared/types.ts';
import { AGE_BUCKET_LABELS, WINDOWS_DAYS } from '../src/shared/treemap.ts';
import { DEFAULT_ARTIFACT_DIR_NAMES, type AppConfig } from './config.ts';
import { buildSignalDefinitions, discoverHost } from './discovery.ts';
import { getMountForPath, getRealMounts, isVirtualPath } from './mounts.ts';

const execFileAsync = promisify(execFile);
const WINDOWS_SECS = WINDOWS_DAYS.map((d) => d * 86400);
const AGE_MAX_SECS = [1 * 86400, 7 * 86400, 30 * 86400, 90 * 86400, 365 * 86400, Number.POSITIVE_INFINITY];

function allocBytesOf(st: fs.Stats): number {
  const blocks = st.blocks;
  if (typeof blocks === 'number' && blocks >= 0) {
    return blocks * 512;
  }
  return st.size;
}

function formatModeOctal(mode: number): string {
  return `0${(mode & 0o7777).toString(8).padStart(3, '0')}`;
}

function formatModeSymbolic(mode: number): string {
  const kind =
    (mode & 0o170000) === 0o040000
      ? 'd'
      : (mode & 0o170000) === 0o120000
        ? 'l'
        : (mode & 0o170000) === 0o100000
          ? '-'
          : 's';
  const bits = [0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001];
  const chars = ['r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'];
  let out = kind;
  for (let i = 0; i < 9; i += 1) {
    let ch = (mode & bits[i]) !== 0 ? chars[i] : '-';
    if (i === 2 && (mode & 0o4000) !== 0) ch = ch === 'x' ? 's' : 'S';
    if (i === 5 && (mode & 0o2000) !== 0) ch = ch === 'x' ? 's' : 'S';
    if (i === 8 && (mode & 0o1000) !== 0) ch = ch === 'x' ? 't' : 'T';
    out += ch;
  }
  return out;
}

function loadIdMap(filePath: string): Map<number, string> {
  const map = new Map<number, string>();
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    for (const line of raw.split('\n')) {
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(':');
      if (parts.length >= 3) {
        const id = Number.parseInt(parts[2], 10);
        if (Number.isFinite(id)) map.set(id, parts[0]);
      }
    }
  } catch {
    // ignore
  }
  return map;
}

function getAgeBucketIndex(ageSec: number): number {
  for (let i = 0; i < AGE_MAX_SECS.length; i += 1) {
    if (ageSec <= AGE_MAX_SECS[i]) return i;
  }
  return AGE_MAX_SECS.length - 1;
}

interface InternalNode {
  name: string;
  path: string;
  is_dir: boolean;
  kind: EntryKind;
  alloc: number;
  app: number;
  files: number;
  dirs: number;
  uid: number;
  gid: number;
  owner: string;
  group: string;
  mode: string;
  mode_octal: string;
  nlink: number;
  hidden: boolean;
  mtime_max: number;
  ctime_max: number;
  atime_max: number;
  recent_m: number[];
  recent_c: number[];
  recent_x: number[];
  age_alloc: number[];
  age_files: number[];
  children: Map<string, InternalNode>;
  direct_files: TreeNode[];
}

function makeInternalNode(
  name: string,
  nodePath: string,
  st: fs.Stats,
  uidMap: Map<number, string>,
  gidMap: Map<number, string>
): InternalNode {
  return {
    name,
    path: nodePath,
    is_dir: true,
    kind: 'dir',
    alloc: 0,
    app: 0,
    files: 0,
    dirs: 0,
    uid: st.uid,
    gid: st.gid,
    owner: uidMap.get(st.uid) ?? String(st.uid),
    group: gidMap.get(st.gid) ?? String(st.gid),
    mode: formatModeSymbolic(st.mode),
    mode_octal: formatModeOctal(st.mode),
    nlink: st.nlink,
    hidden: name.startsWith('.') && name !== '/' && name !== '.',
    mtime_max: st.mtimeMs / 1000,
    ctime_max: st.ctimeMs / 1000,
    atime_max: st.atimeMs / 1000,
    recent_m: [0, 0, 0, 0, 0],
    recent_c: [0, 0, 0, 0, 0],
    recent_x: [0, 0, 0, 0, 0],
    age_alloc: [0, 0, 0, 0, 0, 0],
    age_files: [0, 0, 0, 0, 0, 0],
    children: new Map(),
    direct_files: [],
  };
}

function pushTop(list: FileEntry[], entry: FileEntry, limit: number, key: 'alloc' | 'sparse_delta'): void {
  const val = key === 'sparse_delta' ? (entry.sparse_delta ?? 0) : entry.alloc;
  if (val <= 0) return;
  if (list.length < limit) {
    list.push(entry);
    if (list.length === limit) {
      list.sort((a, b) => ((key === 'sparse_delta' ? b.sparse_delta ?? 0 : b.alloc) - (key === 'sparse_delta' ? a.sparse_delta ?? 0 : a.alloc)));
    }
    return;
  }
  const tail = list[list.length - 1];
  const tailVal = key === 'sparse_delta' ? (tail.sparse_delta ?? 0) : tail.alloc;
  if (val <= tailVal) return;
  list[list.length - 1] = entry;
  list.sort((a, b) => ((key === 'sparse_delta' ? b.sparse_delta ?? 0 : b.alloc) - (key === 'sparse_delta' ? a.sparse_delta ?? 0 : a.alloc)));
}

function pruneNode(node: InternalNode, maxChildren = 60): TreeNode {
  const allItems: TreeNode[] = [
    ...Array.from(node.children.values()).map((c) => pruneNode(c, maxChildren)),
    ...node.direct_files,
  ];
  allItems.sort((a, b) => b.alloc - a.alloc);

  const outChildren: TreeNode[] = [];
  let otherAlloc = 0;
  let otherApp = 0;
  let otherFiles = 0;
  let otherDirs = 0;
  let truncatedCount = 0;
  const otherRm = [0, 0, 0, 0, 0];
  const otherRc = [0, 0, 0, 0, 0];
  const otherRx = [0, 0, 0, 0, 0];

  for (let i = 0; i < allItems.length; i += 1) {
    const ch = allItems[i];
    if (i < maxChildren) {
      outChildren.push(ch);
    } else {
      truncatedCount += 1;
      otherAlloc += ch.alloc;
      otherApp += ch.app;
      otherFiles += ch.is_dir ? ch.files : (ch.files || 1);
      otherDirs += ch.is_dir ? 1 : 0;
      for (let w = 0; w < 5; w += 1) {
        otherRm[w] += ch.recent_m?.[w] ?? 0;
        otherRc[w] += ch.recent_c?.[w] ?? 0;
        otherRx[w] += ch.recent_x?.[w] ?? 0;
      }
    }
  }

  if (truncatedCount > 0) {
    outChildren.push({
      name: `(+${truncatedCount} other items)`,
      path: node.path,
      is_dir: false,
      kind: 'bucket',
      is_bucket: true,
      truncated: true,
      truncated_count: truncatedCount,
      alloc: otherAlloc,
      app: otherApp,
      sparse_delta: Math.max(0, otherApp - otherAlloc),
      files: otherFiles,
      dirs: otherDirs,
      mtime_max: 0,
      ctime_max: 0,
      recent_m: otherRm,
      recent_c: otherRc,
      recent_x: otherRx,
      children: [],
    });
  }

  return {
    name: node.name,
    path: node.path,
    is_dir: true,
    kind: 'dir',
    alloc: node.alloc,
    app: node.app,
    sparse_delta: Math.max(0, node.app - node.alloc),
    files: node.files,
    dirs: node.dirs,
    uid: node.uid,
    gid: node.gid,
    owner: node.owner,
    group: node.group,
    mode: node.mode,
    mode_octal: node.mode_octal,
    nlink: node.nlink,
    hidden: node.hidden,
    mtime_max: node.mtime_max,
    ctime_max: node.ctime_max,
    atime_max: node.atime_max,
    recent_m: node.recent_m,
    recent_c: node.recent_c,
    recent_x: node.recent_x,
    age_alloc: node.age_alloc,
    age_files: node.age_files,
    children: outChildren,
  };
}

function extractTopDirs(node: InternalNode, depth = 0, maxDepth = 2, out: Record<string, number> = {}): Record<string, number> {
  out[node.path] = node.alloc;
  if (depth < maxDepth) {
    for (const ch of node.children.values()) {
      extractTopDirs(ch, depth + 1, maxDepth, out);
    }
  }
  return out;
}

function extractRecentDirs(root: InternalNode): RecentDirEntry[] {
  const flat: RecentDirEntry[] = [];
  const walk = (n: InternalNode, depth: number): void => {
    const maxChildM = [0, 0, 0, 0, 0];
    const maxChildC = [0, 0, 0, 0, 0];
    const maxChildX = [0, 0, 0, 0, 0];
    for (const ch of n.children.values()) {
      for (let i = 0; i < 5; i += 1) {
        if (ch.recent_m[i] > maxChildM[i]) maxChildM[i] = ch.recent_m[i];
        if (ch.recent_c[i] > maxChildC[i]) maxChildC[i] = ch.recent_c[i];
        if (ch.recent_x[i] > maxChildX[i]) maxChildX[i] = ch.recent_x[i];
      }
      walk(ch, depth + 1);
    }
    flat.push({
      path: n.path,
      name: n.name,
      depth,
      alloc: n.alloc,
      files: n.files,
      recent_m: n.recent_m,
      recent_c: n.recent_c,
      recent_x: n.recent_x,
      leaf_m: n.recent_m.map((v, i) => v > 0 && maxChildM[i] < 0.9 * v),
      leaf_c: n.recent_c.map((v, i) => v > 0 && maxChildC[i] < 0.9 * v),
      leaf_x: n.recent_x.map((v, i) => v > 0 && maxChildX[i] < 0.9 * v),
    });
  };
  walk(root, 0);
  return flat;
}

async function quickSize(
  target: string,
  crossFs: boolean
): Promise<{ alloc: number; app: number; files: number; unreadable: number; hardlinks_saved: number } | null> {
  let st0: fs.Stats;
  try {
    st0 = await fs.promises.lstat(target);
  } catch {
    return null;
  }
  if (st0.isFile()) {
    return {
      alloc: allocBytesOf(st0),
      app: st0.size,
      files: 1,
      unreadable: 0,
      hardlinks_saved: 0,
    };
  }
  if (!st0.isDirectory()) return null;

  const rootDev = st0.dev;
  const seen = new Set<string>();
  let alloc = 0;
  let app = 0;
  let files = 0;
  let unreadable = 0;
  let hlSaved = 0;
  const stack: string[] = [target];
  let steps = 0;

  while (stack.length > 0) {
    const dir = stack.pop()!;
    steps += 1;
    if (steps % 400 === 0) {
      await new Promise<void>((r) => setImmediate(r));
    }
    let entries: fs.Dirent[];
    try {
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch {
      unreadable += 1;
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      let st: fs.Stats;
      try {
        st = await fs.promises.lstat(full);
      } catch {
        unreadable += 1;
        continue;
      }
      if (st.isDirectory()) {
        if (isVirtualPath(full)) continue;
        if (!crossFs && st.dev !== rootDev) continue;
        stack.push(full);
      } else if (st.isFile()) {
        const a = allocBytesOf(st);
        if (st.nlink > 1) {
          const key = `${st.dev}:${st.ino}`;
          if (seen.has(key)) {
            hlSaved += a;
            continue;
          }
          seen.add(key);
        }
        alloc += a;
        app += st.size;
        files += 1;
      }
    }
  }
  return { alloc, app, files, unreadable, hardlinks_saved: hlSaved };
}

async function probeDeletedOpenFiles(): Promise<DeletedOpenEntry[]> {
  try {
    const { stdout } = await execFileAsync('lsof', ['-nP', '+L1'], { timeout: 4000, maxBuffer: 2 * 1024 * 1024 });
    const lines = stdout.trim().split('\n');
    if (lines.length <= 1) return [];
    const seen = new Map<string, DeletedOpenEntry>();
    for (let i = 1; i < lines.length; i += 1) {
      const parts = lines[i].trim().split(/\s+/);
      if (parts.length < 10) continue;
      const [cmd, pid, user, , , , sizeStr] = parts;
      const name = parts.slice(9).join(' ');
      if (!/^\d+$/.test(sizeStr)) continue;
      const sz = Number.parseInt(sizeStr, 10);
      if (sz < 5 * 1024 * 1024) continue;
      const key = `${pid}:${name}`;
      const prev = seen.get(key);
      if (!prev || sz > prev.size) {
        seen.set(key, { cmd, pid, user, size: sz, name });
      }
    }
    return Array.from(seen.values())
      .sort((a, b) => b.size - a.size)
      .slice(0, 30);
  } catch {
    return [];
  }
}

export class ScannerState {
  public progress: ScanProgress;
  public data: ScanPayload | null = null;
  public flatFiles: FileEntry[] = [];
  public maxDepth: number;
  public crossFs: boolean;
  private cancelId = 0;
  private readonly cfg: AppConfig;
  private uidMap = new Map<number, string>();
  private gidMap = new Map<number, string>();

  constructor(cfg: AppConfig) {
    this.cfg = cfg;
    this.maxDepth = cfg.maxDepth;
    this.crossFs = cfg.crossFs;
    this.uidMap = loadIdMap('/etc/passwd');
    this.gidMap = loadIdMap('/etc/group');
    this.progress = {
      running: false,
      done: false,
      cancelled: false,
      phase: 'idle',
      root_path: cfg.defaultPath,
      files_scanned: 0,
      dirs_scanned: 0,
      bytes_scanned: 0,
      current_path: '',
      elapsed_s: 0,
      error: null,
      scan_id: 0,
    };
  }

  cancelScan(): void {
    this.cancelId += 1;
    this.progress.running = false;
    this.progress.cancelled = true;
    this.progress.phase = 'cancelled';
  }

  startScan(targetPath: string, opts: { maxDepth?: number; crossFs?: boolean } = {}): void {
    let resolved = path.resolve(targetPath);
    try {
      resolved = fs.realpathSync(resolved);
    } catch {
      this.progress = {
        ...this.progress,
        running: false,
        done: false,
        error: `Path does not exist or is unreadable: ${targetPath}`,
      };
      return;
    }
    let st: fs.Stats;
    try {
      st = fs.statSync(resolved);
    } catch {
      this.progress = {
        ...this.progress,
        running: false,
        done: false,
        error: `Unable to inspect path: ${resolved}`,
      };
      return;
    }
    if (!st.isDirectory()) {
      this.progress = {
        ...this.progress,
        running: false,
        done: false,
        error: `Not a directory: ${resolved}`,
      };
      return;
    }

    this.cancelId += 1;
    const scanId = this.cancelId;
    if (opts.maxDepth !== undefined) {
      this.maxDepth = Math.max(2, Math.min(8, Math.floor(opts.maxDepth)));
    }
    if (opts.crossFs !== undefined) {
      this.crossFs = Boolean(opts.crossFs);
    }

    this.progress = {
      running: true,
      done: false,
      cancelled: false,
      phase: 'walking filesystem',
      root_path: resolved,
      files_scanned: 0,
      dirs_scanned: 0,
      bytes_scanned: 0,
      current_path: resolved,
      elapsed_s: 0,
      error: null,
      scan_id: scanId,
    };

    void this.runScan(scanId, resolved, this.maxDepth, this.crossFs);
  }

  private async runScan(scanId: number, rootPath: string, maxDepth: number, crossFs: boolean): Promise<void> {
    const startMs = Date.now();
    const nowSec = startMs / 1000;
    const cutoffs = WINDOWS_SECS.map((s) => nowSec - s);
    const cutoff30 = cutoffs[cutoffs.length - 1];

    let rootSt: fs.Stats;
    try {
      rootSt = await fs.promises.stat(rootPath);
    } catch (err) {
      if (this.cancelId === scanId) {
        this.progress.running = false;
        this.progress.error = err instanceof Error ? err.message : 'Unable to stat target';
      }
      return;
    }

    this.uidMap = loadIdMap('/etc/passwd');
    this.gidMap = loadIdMap('/etc/group');

    const rootDev = rootSt.dev;
    const rootName = rootPath === '/' ? '/' : path.basename(rootPath) || rootPath;
    const rootNode = makeInternalNode(rootName, rootPath, rootSt, this.uidMap, this.gidMap);
    const nodeIndex = new Map<string, InternalNode>([[rootPath, rootNode]]);

    const artifactSet = new Set(
      (this.cfg.localConfig.artifact_dir_names ?? DEFAULT_ARTIFACT_DIR_NAMES).map((n) => n.toLowerCase())
    );
    const ignoreGlobs = (this.cfg.localConfig.ignore_globs ?? []).map((g) => g.toLowerCase());

    const seenInodes = new Set<string>();
    const extTotals = new Map<string, { alloc: number; app: number; files: number }>();
    const ageBuckets: AgeBucket[] = AGE_BUCKET_LABELS.map((label, idx) => ({
      label,
      min_days: idx === 0 ? 0 : [1, 7, 30, 90, 365][idx - 1],
      max_days: idx === 5 ? null : [1, 7, 30, 90, 365][idx],
      alloc: 0,
      files: 0,
    }));

    const topFiles: FileEntry[] = [];
    const topSparse: FileEntry[] = [];
    const recM: FileEntry[] = [];
    const recC: FileEntry[] = [];
    const recX: FileEntry[] = [];
    const flatFiles: FileEntry[] = [];
    const brokenSymlinks: BrokenSymlinkEntry[] = [];
    const emptyDirs: EmptyDirEntry[] = [];
    const unreadableSamples: string[] = [];

    const artifactAncestors = new Map<string, ArtifactEntry>();

    let hlSaved = 0;
    let unreadableCount = 0;
    let filesScanned = 0;
    let dirsScanned = 0;
    let symlinksScanned = 0;
    let brokenSymlinksCount = 0;
    let emptyDirsCount = 0;
    let sparseFilesCount = 0;
    let sparseApparentExtra = 0;
    let hiddenFilesCount = 0;
    let hiddenAlloc = 0;
    let bytesScanned = 0;
    let lastUpdate = startMs;
    let iterations = 0;

    interface StackItem {
      dir: string;
      depth: number;
      ancestors: InternalNode[];
      activeArts: string[];
    }
    const stack: StackItem[] = [{ dir: rootPath, depth: 0, ancestors: [rootNode], activeArts: [] }];

    while (stack.length > 0) {
      if (this.cancelId !== scanId) return;
      iterations += 1;
      if (iterations % 120 === 0) {
        await new Promise<void>((r) => setImmediate(r));
      }

      const { dir, depth, ancestors, activeArts } = stack.pop()!;
      dirsScanned += 1;
      for (const a of ancestors) a.dirs += 1;

      const nowMs = Date.now();
      if (nowMs - lastUpdate > 180) {
        if (this.cancelId !== scanId) return;
        this.progress.files_scanned = filesScanned;
        this.progress.dirs_scanned = dirsScanned;
        this.progress.bytes_scanned = bytesScanned;
        this.progress.current_path = dir;
        this.progress.elapsed_s = Number(((nowMs - startMs) / 1000).toFixed(2));
        lastUpdate = nowMs;
      }

      let entries: fs.Dirent[];
      try {
        entries = await fs.promises.readdir(dir, { withFileTypes: true });
      } catch {
        unreadableCount += 1;
        if (unreadableSamples.length < 60) unreadableSamples.push(dir);
        continue;
      }

      if (entries.length === 0 && dir !== rootPath) {
        emptyDirsCount += 1;
        if (emptyDirs.length < 150) {
          try {
            const dst = await fs.promises.lstat(dir);
            emptyDirs.push({
              path: dir,
              mtime: dst.mtimeMs / 1000,
              hidden: path.basename(dir).startsWith('.'),
            });
          } catch {
            // skip
          }
        }
      }

      const curNode = depth <= maxDepth ? ancestors[ancestors.length - 1] : null;
      const directFileCandidates: TreeNode[] = [];

      for (const entry of entries) {
        const ename = entry.name;
        const epath = path.join(dir, ename);
        if (ignoreGlobs.some((g) => ename.toLowerCase() === g || epath.toLowerCase().includes(g))) {
          continue;
        }

        let st: fs.Stats;
        try {
          st = await fs.promises.lstat(epath);
        } catch {
          unreadableCount += 1;
          if (unreadableSamples.length < 60) unreadableSamples.push(epath);
          continue;
        }

        if (st.isSymbolicLink()) {
          symlinksScanned += 1;
          try {
            const linkTarget = await fs.promises.readlink(epath);
            const resolvedTarget = path.isAbsolute(linkTarget) ? linkTarget : path.resolve(dir, linkTarget);
            let broken = false;
            try {
              await fs.promises.stat(resolvedTarget);
            } catch {
              broken = true;
            }
            if (broken) {
              brokenSymlinksCount += 1;
              if (brokenSymlinks.length < 150) {
                brokenSymlinks.push({
                  path: epath,
                  target: linkTarget,
                  mtime: st.mtimeMs / 1000,
                });
              }
            }
            if (curNode) {
              directFileCandidates.push({
                name: ename,
                path: epath,
                is_dir: false,
                kind: 'symlink',
                alloc: 0,
                app: st.size,
                sparse_delta: 0,
                files: 1,
                dirs: 0,
                uid: st.uid,
                gid: st.gid,
                owner: this.uidMap.get(st.uid) ?? String(st.uid),
                group: this.gidMap.get(st.gid) ?? String(st.gid),
                mode: formatModeSymbolic(st.mode),
                mode_octal: formatModeOctal(st.mode),
                nlink: st.nlink,
                hidden: ename.startsWith('.'),
                symlink_target: linkTarget,
                broken_symlink: broken,
                mtime_max: st.mtimeMs / 1000,
                ctime_max: st.ctimeMs / 1000,
                atime_max: st.atimeMs / 1000,
                recent_m: [0, 0, 0, 0, 0],
                recent_c: [0, 0, 0, 0, 0],
                recent_x: [0, 0, 0, 0, 0],
                children: [],
              });
            }
          } catch {
            // unreadable symlink target
          }
          continue;
        }

        if (st.isDirectory()) {
          if (isVirtualPath(epath)) continue;
          if (!crossFs && st.dev !== rootDev) continue;

          let nextAnc = ancestors;
          if (depth < maxDepth && curNode) {
            const child = makeInternalNode(ename, epath, st, this.uidMap, this.gidMap);
            curNode.children.set(epath, child);
            nodeIndex.set(epath, child);
            nextAnc = [...ancestors, child];
          }

          const lname = ename.toLowerCase();
          let nextArts = activeArts;
          if (artifactSet.has(lname) && !activeArts.some((ap) => artifactAncestors.get(ap)?.name.toLowerCase() === lname)) {
            artifactAncestors.set(epath, { name: ename, path: epath, alloc: 0, files: 0 });
            nextArts = [...activeArts, epath];
          }

          stack.push({ dir: epath, depth: depth + 1, ancestors: nextAnc, activeArts: nextArts });
          continue;
        }

        if (st.isFile()) {
          const alloc = allocBytesOf(st);
          if (st.nlink > 1) {
            const key = `${st.dev}:${st.ino}`;
            if (seenInodes.has(key)) {
              hlSaved += alloc;
              continue;
            }
            seenInodes.add(key);
          }

          const app = st.size;
          const sparseDelta = app > alloc + 65536 && app > 1024 * 1024 ? app - alloc : 0;
          if (sparseDelta > 0) {
            sparseFilesCount += 1;
            sparseApparentExtra += sparseDelta;
          }

          const hidden = ename.startsWith('.');
          if (hidden) {
            hiddenFilesCount += 1;
            hiddenAlloc += alloc;
          }

          const mt = st.mtimeMs / 1000;
          const ct = st.ctimeMs / 1000;
          const at = st.atimeMs / 1000;
          const xt = Math.max(mt, ct);
          const ageIdx = getAgeBucketIndex(Math.max(0, nowSec - xt));

          filesScanned += 1;
          bytesScanned += alloc;

          ageBuckets[ageIdx].alloc += alloc;
          ageBuckets[ageIdx].files += 1;

          const dotIdx = ename.lastIndexOf('.');
          const ext = dotIdx > 0 && dotIdx < ename.length - 1
            ? (ename.slice(dotIdx).toLowerCase().length <= 12 ? ename.slice(dotIdx).toLowerCase() : '<long ext>')
            : '<no ext>';
          const prevExt = extTotals.get(ext);
          if (prevExt) {
            prevExt.alloc += alloc;
            prevExt.app += app;
            prevExt.files += 1;
          } else {
            extTotals.set(ext, { alloc, app, files: 1 });
          }

          const mFlags = mt >= cutoff30 ? cutoffs.map((c) => mt >= c) : null;
          const cFlags = ct >= cutoff30 ? cutoffs.map((c) => ct >= c) : null;
          const xFlags = xt >= cutoff30 ? cutoffs.map((c) => xt >= c) : null;

          for (const a of ancestors) {
            a.alloc += alloc;
            a.app += app;
            a.files += 1;
            if (mt > a.mtime_max) a.mtime_max = mt;
            if (ct > a.ctime_max) a.ctime_max = ct;
            if (at > a.atime_max) a.atime_max = at;
            a.age_alloc[ageIdx] += alloc;
            a.age_files[ageIdx] += 1;
            if (mFlags) {
              for (let i = 0; i < 5; i += 1) if (mFlags[i]) a.recent_m[i] += alloc;
            }
            if (cFlags) {
              for (let i = 0; i < 5; i += 1) if (cFlags[i]) a.recent_c[i] += alloc;
            }
            if (xFlags) {
              for (let i = 0; i < 5; i += 1) if (xFlags[i]) a.recent_x[i] += alloc;
            }
          }

          for (const ap of activeArts) {
            const art = artifactAncestors.get(ap);
            if (art) {
              art.alloc += alloc;
              art.files += 1;
            }
          }

          const owner = this.uidMap.get(st.uid) ?? String(st.uid);
          const group = this.gidMap.get(st.gid) ?? String(st.gid);
          const modeSym = formatModeSymbolic(st.mode);
          const modeOct = formatModeOctal(st.mode);

          const fileRecord: FileEntry = {
            path: epath,
            name: ename,
            kind: 'file',
            alloc,
            app,
            sparse_delta: Math.max(0, app - alloc),
            mtime: mt,
            ctime: ct,
            atime: at,
            uid: st.uid,
            gid: st.gid,
            owner,
            group,
            mode: modeSym,
            mode_octal: modeOct,
            nlink: st.nlink,
            hidden,
            ext,
            depth,
          };

          if (flatFiles.length < 4000) {
            flatFiles.push(fileRecord);
          }

          pushTop(topFiles, fileRecord, 200, 'alloc');
          if (sparseDelta > 0) pushTop(topSparse, fileRecord, 100, 'sparse_delta');
          if (mFlags) pushTop(recM, fileRecord, 200, 'alloc');
          if (cFlags) pushTop(recC, fileRecord, 200, 'alloc');
          if (xFlags) pushTop(recX, fileRecord, 200, 'alloc');

          if (curNode) {
            directFileCandidates.push({
              name: ename,
              path: epath,
              is_dir: false,
              kind: 'file',
              alloc,
              app,
              sparse_delta: Math.max(0, app - alloc),
              files: 1,
              dirs: 0,
              uid: st.uid,
              gid: st.gid,
              owner,
              group,
              mode: modeSym,
              mode_octal: modeOct,
              nlink: st.nlink,
              hidden,
              mtime_max: mt,
              ctime_max: ct,
              atime_max: at,
              recent_m: mFlags ? mFlags.map((f) => (f ? alloc : 0)) : [0, 0, 0, 0, 0],
              recent_c: cFlags ? cFlags.map((f) => (f ? alloc : 0)) : [0, 0, 0, 0, 0],
              recent_x: xFlags ? xFlags.map((f) => (f ? alloc : 0)) : [0, 0, 0, 0, 0],
              age_alloc: ageBuckets.map((_, i) => (i === ageIdx ? alloc : 0)),
              age_files: ageBuckets.map((_, i) => (i === ageIdx ? 1 : 0)),
              children: [],
            });
          }
        }
      }

      if (curNode && directFileCandidates.length > 0) {
        directFileCandidates.sort((a, b) => b.alloc - a.alloc);
        const kept = directFileCandidates.slice(0, 45);
        const tail = directFileCandidates.slice(45);
        if (tail.length > 0) {
          const tailAlloc = tail.reduce((s, c) => s + c.alloc, 0);
          const tailApp = tail.reduce((s, c) => s + c.app, 0);
          const rm = [0, 0, 0, 0, 0];
          const rc = [0, 0, 0, 0, 0];
          const rx = [0, 0, 0, 0, 0];
          for (const t of tail) {
            for (let i = 0; i < 5; i += 1) {
              rm[i] += t.recent_m[i] ?? 0;
              rc[i] += t.recent_c[i] ?? 0;
              rx[i] += t.recent_x[i] ?? 0;
            }
          }
          kept.push({
            name: `(+${tail.length} other files)`,
            path: dir,
            is_dir: false,
            kind: 'bucket',
            is_bucket: true,
            truncated: true,
            truncated_count: tail.length,
            alloc: tailAlloc,
            app: tailApp,
            sparse_delta: Math.max(0, tailApp - tailAlloc),
            files: tail.length,
            dirs: 0,
            mtime_max: 0,
            ctime_max: 0,
            recent_m: rm,
            recent_c: rc,
            recent_x: rx,
            children: [],
          });
        }
        curNode.direct_files = kept;
      }
    }

    if (this.cancelId !== scanId) return;

    this.progress.phase = 'discovering universal signals';
    this.progress.files_scanned = filesScanned;
    this.progress.dirs_scanned = dirsScanned;
    this.progress.bytes_scanned = bytesScanned;

    const signalDefs = buildSignalDefinitions(this.cfg);
    const signals: SignalEntry[] = [];
    for (const def of signalDefs) {
      if (this.cancelId !== scanId) return;
      if (!fs.existsSync(def.path)) continue;
      let rpath = def.path;
      try {
        rpath = fs.realpathSync(def.path);
      } catch {
        continue;
      }
      const indexed = nodeIndex.get(rpath);
      if (indexed) {
        signals.push({
          label: def.label,
          path: def.path,
          category: def.category,
          alloc: indexed.alloc,
          app: indexed.app,
          files: indexed.files,
          recent_7d: indexed.recent_x[2],
          unreadable: 0,
          hardlinks_saved: 0,
          cmd: def.cmd,
          source: def.source === 'config' ? 'config' : 'scan',
          discovered_by: def.discovered_by,
        });
      } else {
        const q = await quickSize(def.path, crossFs);
        if (q && (q.alloc > 0 || q.unreadable > 0)) {
          signals.push({
            label: def.label,
            path: def.path,
            category: def.category,
            alloc: q.alloc,
            app: q.app,
            files: q.files,
            recent_7d: null,
            unreadable: q.unreadable,
            hardlinks_saved: q.hardlinks_saved,
            cmd: def.cmd,
            source: def.source,
            discovered_by: def.discovered_by,
          });
        }
      }
    }
    signals.sort((a, b) => b.alloc - a.alloc);

    const artifacts: ArtifactEntry[] = Array.from(artifactAncestors.values())
      .filter((a) => a.alloc >= 1024 * 1024)
      .sort((a, b) => b.alloc - a.alloc)
      .slice(0, 40);

    const extensions: ExtensionEntry[] = Array.from(extTotals.entries())
      .map(([ext, stats]) => ({ ext, alloc: stats.alloc, app: stats.app, files: stats.files }))
      .sort((a, b) => b.alloc - a.alloc)
      .slice(0, 50);

    const deletedOpen = await probeDeletedOpenFiles();
    const mounts = getRealMounts();
    const rootMount = getMountForPath(rootPath, mounts);
    const host = discoverHost(this.cfg);

    const elapsed = Number(((Date.now() - startMs) / 1000).toFixed(2));
    flatFiles.sort((a, b) => b.alloc - a.alloc);

    const payload: ScanPayload = {
      api_version: '2.0',
      backend: 'express',
      generated_at: Date.now() / 1000,
      root_path: rootPath,
      is_root_user: this.cfg.isRootUser,
      cross_fs: crossFs,
      max_depth: maxDepth,
      elapsed_s: elapsed,
      files_scanned: filesScanned,
      dirs_scanned: dirsScanned,
      symlinks_scanned: symlinksScanned,
      broken_symlinks_count: brokenSymlinksCount,
      empty_dirs_count: emptyDirsCount,
      sparse_files_count: sparseFilesCount,
      sparse_apparent_extra: sparseApparentExtra,
      hidden_files_count: hiddenFilesCount,
      hidden_alloc: hiddenAlloc,
      bytes_scanned: rootNode.alloc,
      apparent_scanned: rootNode.app,
      hardlinks_saved: hlSaved,
      unreadable_count: unreadableCount,
      unreadable_samples: unreadableSamples,
      mounts,
      root_mount: rootMount,
      tree: pruneNode(rootNode, 60),
      top_files: topFiles,
      top_sparse_files: topSparse,
      recent_files: { m: recM, c: recC, x: recX },
      recent_dirs: extractRecentDirs(rootNode),
      age_buckets: ageBuckets,
      signals,
      artifacts,
      extensions,
      deleted_open: deletedOpen,
      broken_symlinks: brokenSymlinks,
      empty_dirs: emptyDirs,
      top_dirs_map: extractTopDirs(rootNode, 0, 2),
      windows_days: [...WINDOWS_DAYS],
      host,
      redaction_active: false,
      redaction_rules_count: 0,
    };

    if (this.cancelId !== scanId) return;
    this.data = payload;
    this.flatFiles = flatFiles;
    this.progress = {
      ...this.progress,
      running: false,
      done: true,
      cancelled: false,
      phase: 'complete',
      files_scanned: filesScanned,
      dirs_scanned: dirsScanned,
      bytes_scanned: rootNode.alloc,
      elapsed_s: elapsed,
    };
  }

  /**
   * On-demand live directory listing (used for deep drill-down and expanding truncated buckets).
   */
  async liveListDir(targetPath: string, limit = 500): Promise<TreeNode | { error: string }> {
    let resolved = path.resolve(targetPath);
    try {
      resolved = fs.realpathSync(resolved);
    } catch (err) {
      return { error: err instanceof Error ? err.message : 'Invalid path' };
    }
    let dirStat: fs.Stats;
    try {
      dirStat = await fs.promises.stat(resolved);
    } catch (err) {
      return { error: err instanceof Error ? err.message : 'Cannot inspect directory' };
    }
    if (!dirStat.isDirectory()) return { error: `Not a directory: ${resolved}` };

    const nowSec = Date.now() / 1000;
    const cutoffs = WINDOWS_SECS.map((s) => nowSec - s);
    const children: TreeNode[] = [];
    let totAlloc = 0;
    let totApp = 0;
    let totFiles = 0;
    let totDirs = 0;

    try {
      const entries = await fs.promises.readdir(resolved, { withFileTypes: true });
      for (const entry of entries) {
        const epath = path.join(resolved, entry.name);
        let st: fs.Stats;
        try {
          st = await fs.promises.lstat(epath);
        } catch {
          continue;
        }
        if (st.isSymbolicLink()) {
          let target = '';
          let broken = false;
          try {
            target = await fs.promises.readlink(epath);
            const absTarget = path.isAbsolute(target) ? target : path.resolve(resolved, target);
            try {
              await fs.promises.stat(absTarget);
            } catch {
              broken = true;
            }
          } catch {
            // ignore
          }
          children.push({
            name: entry.name,
            path: epath,
            is_dir: false,
            kind: 'symlink',
            alloc: 0,
            app: st.size,
            files: 1,
            dirs: 0,
            uid: st.uid,
            gid: st.gid,
            owner: this.uidMap.get(st.uid) ?? String(st.uid),
            group: this.gidMap.get(st.gid) ?? String(st.gid),
            mode: formatModeSymbolic(st.mode),
            mode_octal: formatModeOctal(st.mode),
            hidden: entry.name.startsWith('.'),
            symlink_target: target,
            broken_symlink: broken,
            mtime_max: st.mtimeMs / 1000,
            ctime_max: st.ctimeMs / 1000,
            atime_max: st.atimeMs / 1000,
            recent_m: [0, 0, 0, 0, 0],
            recent_c: [0, 0, 0, 0, 0],
            recent_x: [0, 0, 0, 0, 0],
            children: [],
          });
          continue;
        }
        if (st.isDirectory()) {
          if (isVirtualPath(epath)) continue;
          const q = await quickSize(epath, this.crossFs);
          if (!q) continue;
          children.push({
            name: entry.name,
            path: epath,
            is_dir: true,
            kind: 'dir',
            alloc: q.alloc,
            app: q.app,
            sparse_delta: Math.max(0, q.app - q.alloc),
            files: q.files,
            dirs: 0,
            uid: st.uid,
            gid: st.gid,
            owner: this.uidMap.get(st.uid) ?? String(st.uid),
            group: this.gidMap.get(st.gid) ?? String(st.gid),
            mode: formatModeSymbolic(st.mode),
            mode_octal: formatModeOctal(st.mode),
            hidden: entry.name.startsWith('.'),
            mtime_max: st.mtimeMs / 1000,
            ctime_max: st.ctimeMs / 1000,
            atime_max: st.atimeMs / 1000,
            recent_m: [0, 0, 0, 0, 0],
            recent_c: [0, 0, 0, 0, 0],
            recent_x: [0, 0, 0, 0, 0],
            children: [],
          });
          totAlloc += q.alloc;
          totApp += q.app;
          totFiles += q.files;
          totDirs += 1;
        } else if (st.isFile()) {
          const a = allocBytesOf(st);
          const mt = st.mtimeMs / 1000;
          const ct = st.ctimeMs / 1000;
          const xt = Math.max(mt, ct);
          children.push({
            name: entry.name,
            path: epath,
            is_dir: false,
            kind: 'file',
            alloc: a,
            app: st.size,
            sparse_delta: Math.max(0, st.size - a),
            files: 1,
            dirs: 0,
            uid: st.uid,
            gid: st.gid,
            owner: this.uidMap.get(st.uid) ?? String(st.uid),
            group: this.gidMap.get(st.gid) ?? String(st.gid),
            mode: formatModeSymbolic(st.mode),
            mode_octal: formatModeOctal(st.mode),
            nlink: st.nlink,
            hidden: entry.name.startsWith('.'),
            mtime_max: mt,
            ctime_max: ct,
            atime_max: st.atimeMs / 1000,
            recent_m: cutoffs.map((c) => (mt >= c ? a : 0)),
            recent_c: cutoffs.map((c) => (ct >= c ? a : 0)),
            recent_x: cutoffs.map((c) => (xt >= c ? a : 0)),
            children: [],
          });
          totAlloc += a;
          totApp += st.size;
          totFiles += 1;
        }
      }
    } catch (err) {
      return { error: err instanceof Error ? err.message : 'Unable to list directory' };
    }

    children.sort((a, b) => b.alloc - a.alloc);
    return {
      name: path.basename(resolved) || resolved,
      path: resolved,
      is_dir: true,
      kind: 'dir',
      live: true,
      alloc: totAlloc,
      app: totApp,
      sparse_delta: Math.max(0, totApp - totAlloc),
      files: totFiles,
      dirs: totDirs,
      uid: dirStat.uid,
      gid: dirStat.gid,
      owner: this.uidMap.get(dirStat.uid) ?? String(dirStat.uid),
      group: this.gidMap.get(dirStat.gid) ?? String(dirStat.gid),
      mode: formatModeSymbolic(dirStat.mode),
      mode_octal: formatModeOctal(dirStat.mode),
      mtime_max: dirStat.mtimeMs / 1000,
      ctime_max: dirStat.ctimeMs / 1000,
      atime_max: dirStat.atimeMs / 1000,
      recent_m: [0, 0, 0, 0, 0],
      recent_c: [0, 0, 0, 0, 0],
      recent_x: [0, 0, 0, 0, 0],
      children: children.slice(0, Math.max(10, Math.min(2000, limit))),
    };
  }
}
