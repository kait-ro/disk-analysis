import fs from 'node:fs';
import path from 'node:path';
import type { DiffResult, DiffRow, ScanPayload, SnapshotSummary } from '../src/shared/types.ts';

const SAFE_SNAP_RE = /^[A-Za-z0-9_.-]+\.json$/;

export interface StoredSnapshot {
  id: string;
  label: string;
  generated_at: number;
  root_path: string;
  bytes_scanned: number;
  files_scanned: number;
  root_mount: ScanPayload['root_mount'];
  top_dirs_map: Record<string, number>;
  signals: Record<string, number>;
  signal_labels: Record<string, string>;
}

function ensureDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true });
}

export function resolveSafeSnapshotPath(stateDir: string, snapId: string): string | null {
  if (!SAFE_SNAP_RE.test(snapId)) return null;
  const base = path.resolve(stateDir);
  const resolved = path.resolve(base, snapId);
  if (!resolved.startsWith(base + path.sep)) return null;
  return resolved;
}

function slugifyLabel(label: string): string {
  return label
    .trim()
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
}

function formatStamp(epochSec: number): string {
  const d = new Date(epochSec * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

export function saveSnapshot(stateDir: string, data: ScanPayload, label = ''): StoredSnapshot {
  ensureDir(stateDir);
  const ts = formatStamp(data.generated_at);
  const slug = slugifyLabel(label);
  const id = slug ? `snap-${ts}-${slug}.json` : `snap-${ts}.json`;
  const target = resolveSafeSnapshotPath(stateDir, id);
  if (!target) {
    throw new Error('Invalid snapshot filename');
  }

  const signals: Record<string, number> = {};
  const signalLabels: Record<string, string> = {};
  for (const s of data.signals) {
    signals[s.path] = s.alloc;
    signalLabels[s.path] = s.label;
  }

  const snap: StoredSnapshot = {
    id,
    label: label.trim() || `Snapshot ${ts}`,
    generated_at: data.generated_at,
    root_path: data.root_path,
    bytes_scanned: data.bytes_scanned,
    files_scanned: data.files_scanned,
    root_mount: data.root_mount,
    top_dirs_map: data.top_dirs_map,
    signals,
    signal_labels: signalLabels,
  };

  fs.writeFileSync(target, JSON.stringify(snap, null, 2), 'utf-8');
  return snap;
}

export function listSnapshots(stateDir: string): SnapshotSummary[] {
  ensureDir(stateDir);
  const items: SnapshotSummary[] = [];
  let files: string[];
  try {
    files = fs.readdirSync(stateDir).sort().reverse();
  } catch {
    return items;
  }
  for (const name of files) {
    const filePath = resolveSafeSnapshotPath(stateDir, name);
    if (!filePath) continue;
    try {
      const raw = fs.readFileSync(filePath, 'utf-8');
      const s = JSON.parse(raw) as Partial<StoredSnapshot>;
      items.push({
        id: name,
        label: s.label || name,
        generated_at: s.generated_at || 0,
        root_path: s.root_path || '',
        bytes_scanned: s.bytes_scanned || 0,
        files_scanned: s.files_scanned,
        used: s.root_mount?.used ?? null,
        avail: s.root_mount?.avail ?? null,
      });
    } catch {
      continue;
    }
  }
  return items;
}

export function loadSnapshot(stateDir: string, snapId: string, currentData: ScanPayload | null): StoredSnapshot | null {
  if (snapId === '__current__') {
    if (!currentData) return null;
    const signals: Record<string, number> = {};
    const signalLabels: Record<string, string> = {};
    for (const s of currentData.signals) {
      signals[s.path] = s.alloc;
      signalLabels[s.path] = s.label;
    }
    return {
      id: '__current__',
      label: 'Current live scan',
      generated_at: currentData.generated_at,
      root_path: currentData.root_path,
      bytes_scanned: currentData.bytes_scanned,
      files_scanned: currentData.files_scanned,
      root_mount: currentData.root_mount,
      top_dirs_map: currentData.top_dirs_map,
      signals,
      signal_labels: signalLabels,
    };
  }
  const target = resolveSafeSnapshotPath(stateDir, snapId);
  if (!target || !fs.existsSync(target)) return null;
  try {
    const raw = fs.readFileSync(target, 'utf-8');
    return JSON.parse(raw) as StoredSnapshot;
  } catch {
    return null;
  }
}

export function deleteSnapshot(stateDir: string, snapId: string): boolean {
  const target = resolveSafeSnapshotPath(stateDir, snapId);
  if (!target || !fs.existsSync(target)) return false;
  fs.unlinkSync(target);
  return true;
}

export function computeDiff(a: StoredSnapshot, b: StoredSnapshot): DiffResult {
  const dirKeys = new Set([...Object.keys(a.top_dirs_map || {}), ...Object.keys(b.top_dirs_map || {})]);
  const dirs: DiffRow[] = [];
  for (const key of dirKeys) {
    const va = a.top_dirs_map?.[key] ?? 0;
    const vb = b.top_dirs_map?.[key] ?? 0;
    const delta = vb - va;
    if (delta !== 0) dirs.push({ path: key, a: va, b: vb, delta });
  }
  dirs.sort((x, y) => Math.abs(y.delta) - Math.abs(x.delta));

  const sigKeys = new Set([...Object.keys(a.signals || {}), ...Object.keys(b.signals || {})]);
  const labels = { ...(a.signal_labels || {}), ...(b.signal_labels || {}) };
  const signals: DiffRow[] = [];
  for (const key of sigKeys) {
    const va = a.signals?.[key] ?? 0;
    const vb = b.signals?.[key] ?? 0;
    const delta = vb - va;
    if (delta !== 0 || vb > 0) {
      signals.push({ path: key, label: labels[key] || key, a: va, b: vb, delta });
    }
  }
  signals.sort((x, y) => Math.abs(y.delta) - Math.abs(x.delta) || y.b - x.b);

  const usedA = a.root_mount?.used ?? null;
  const usedB = b.root_mount?.used ?? null;
  return {
    a_meta: {
      label: a.label,
      generated_at: a.generated_at,
      used: usedA,
      bytes_scanned: a.bytes_scanned,
    },
    b_meta: {
      label: b.label,
      generated_at: b.generated_at,
      used: usedB,
      bytes_scanned: b.bytes_scanned,
    },
    used_delta: usedA !== null && usedB !== null ? usedB - usedA : null,
    scanned_delta: b.bytes_scanned - a.bytes_scanned,
    dirs: dirs.slice(0, 100),
    signals: signals.slice(0, 80),
  };
}
