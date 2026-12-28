import type { MapColorMode, MapMetric, TreeNode } from './types';

export interface TreemapRect {
  x: number;
  y: number;
  w: number;
  h: number;
  item: TreeNode;
  value: number;
  depth?: number;
}

export interface IcicleRect {
  x: number;
  y: number;
  w: number;
  h: number;
  depth: number;
  item: TreeNode;
  value: number;
  shareOfRoot: number;
}

export const AGE_BUCKET_LABELS = ['< 24h', '1–7d', '7–30d', '30–90d', '90d–1y', '> 1y'];
export const WINDOWS_DAYS = [1, 3, 7, 14, 30];

export function formatBytes(bytes: number | null | undefined, base: 1024 | 1000 = 1024, signed = false): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—';
  const sign = bytes < 0 ? '-' : signed && bytes > 0 ? '+' : '';
  let val = Math.abs(bytes);
  const units = base === 1024 ? ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] : ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let idx = 0;
  while (val >= base && idx < units.length - 1) {
    val /= base;
    idx += 1;
  }
  if (idx === 0) return `${sign}${Math.round(val)} ${units[0]}`;
  const digits = val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return `${sign}${val.toFixed(digits)} ${units[idx]}`;
}

export function formatTime(ts: number | null | undefined): string {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatAge(ts: number | null | undefined, nowSec = Date.now() / 1000): string {
  if (!ts) return '—';
  const sec = Math.max(0, nowSec - ts);
  if (sec < 60) return `${Math.round(sec)}s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`;
  if (sec < 86400) return `${(sec / 3600).toFixed(1)}h ago`;
  if (sec < 86400 * 365) return `${(sec / 86400).toFixed(1)}d ago`;
  return `${(sec / (86400 * 365)).toFixed(1)}y ago`;
}

export function shellQuote(value: string): string {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

export function sparseRatio(alloc: number, app: number): number | null {
  if (!app || app <= 0) return null;
  if (alloc >= app) return 0;
  return Math.max(0, Math.min(1, 1 - alloc / app));
}

export function getMetricValue(item: TreeNode, metric: MapMetric, windowIdx = 2): number {
  switch (metric) {
    case 'alloc':
      return item.alloc || 0;
    case 'app':
      return item.app || 0;
    case 'files':
      return item.files || (item.is_dir ? 0 : 1);
    case 'sparse':
      return Math.max(0, (item.app || 0) - (item.alloc || 0));
    case 'recent_m':
      return item.recent_m?.[windowIdx] || 0;
    case 'recent_c':
      return item.recent_c?.[windowIdx] || 0;
    case 'recent_x':
      return item.recent_x?.[windowIdx] || 0;
    default:
      return item.alloc || 0;
  }
}

export function getTileColor(
  item: TreeNode,
  ratio: number,
  colorMode: MapColorMode,
  depth = 0,
  nowSec = Date.now() / 1000
): string {
  const clamped = Math.max(0, Math.min(1, ratio));

  if (item.is_bucket) {
    return '#1c1c22';
  }

  if (colorMode === 'kind') {
    if (item.broken_symlink) return 'hsl(30, 72%, 34%)';
    if (item.kind === 'symlink') return 'hsl(210, 18%, 28%)';
    if (item.is_dir) {
      const l = Math.round(14 + clamped * 16);
      return `rgb(${l + 10}, ${l + 10}, ${l + 16})`;
    }
    const l = Math.round(18 + clamped * 18);
    return `rgb(${l + 22}, ${l + 10}, ${l + 12})`;
  }

  if (colorMode === 'depth') {
    const steps = ['#2a1013', '#231619', '#1e1c24', '#1a1e26', '#161b21', '#14171d'];
    return steps[Math.min(steps.length - 1, depth)];
  }

  if (colorMode === 'age') {
    const newest = Math.max(item.mtime_max || 0, item.ctime_max || 0);
    if (!newest) return '#18181d';
    const days = Math.max(0, (nowSec - newest) / 86400);
    if (days <= 1) return '#8f1d23';
    if (days <= 7) return '#641b20';
    if (days <= 30) return '#3f1e24';
    if (days <= 90) return '#2a2229';
    if (days <= 365) return '#1e1f26';
    return '#15161b';
  }

  // Default: 'recent' velocity monochrome + crimson telemetry ramp
  const rec7 = item.recent_x?.[2] || 0;
  const hot = item.alloc > 0 && rec7 >= 0.35 * item.alloc && rec7 >= 50 * 1024 * 1024;
  if (hot) {
    const l = Math.round(22 + clamped * 20);
    const sat = Math.round(52 + clamped * 26);
    return `hsl(357, ${sat}%, ${l}%)`;
  }
  if (item.is_dir) {
    const base = Math.round(22 + clamped * 28);
    return `rgb(${base + 6}, ${base + 5}, ${base + 11})`;
  }
  const base = Math.round(20 + clamped * 22);
  return `rgb(${base + 12}, ${base + 6}, ${base + 8})`;
}

/**
 * Squarified treemap layout (Bruls, Huizing, van Wijk).
 */
export function computeSquarifiedTreemap(
  items: Array<{ item: TreeNode; value: number }>,
  width: number,
  height: number,
  parentPath = '/',
  maxTiles = 48
): TreemapRect[] {
  if (width <= 0 || height <= 0) return [];
  const positive = items
    .filter((entry) => entry.value > 0)
    .sort((a, b) => b.value - a.value);

  if (!positive.length) return [];

  let working = positive;
  if (positive.length > maxTiles) {
    const head = positive.slice(0, maxTiles - 1);
    const tail = positive.slice(maxTiles - 1);
    const tailVal = tail.reduce((acc, entry) => acc + entry.value, 0);
    const tailFiles = tail.reduce((acc, entry) => acc + (entry.item.files || (entry.item.is_dir ? 0 : 1)), 0);
    head.push({
      item: {
        name: `(+${tail.length} more items)`,
        path: parentPath,
        is_dir: false,
        kind: 'bucket',
        is_bucket: true,
        alloc: tail.reduce((acc, e) => acc + (e.item.alloc || 0), 0),
        app: tail.reduce((acc, e) => acc + (e.item.app || 0), 0),
        files: tailFiles,
        dirs: tail.filter((e) => e.item.is_dir).length,
        mtime_max: 0,
        ctime_max: 0,
        recent_m: [0, 0, 0, 0, 0],
        recent_c: [0, 0, 0, 0, 0],
        recent_x: [0, 0, 0, 0, 0],
        children: [],
      },
      value: tailVal,
    });
    working = head;
  }

  const total = working.reduce((sum, entry) => sum + entry.value, 0);
  if (total <= 0) return [];

  const scale = (width * height) / total;
  const scaled = working.map((entry) => ({
    item: entry.item,
    raw: entry.value,
    area: entry.value * scale,
  }));

  const rects: TreemapRect[] = [];
  let rx = 0;
  let ry = 0;
  let rw = width;
  let rh = height;
  let row: typeof scaled = [];

  const worstAspect = (candidates: typeof scaled, side: number): number => {
    if (!candidates.length || side <= 0) return Number.POSITIVE_INFINITY;
    let sum = 0;
    let maxA = 0;
    let minA = Number.POSITIVE_INFINITY;
    for (const c of candidates) {
      sum += c.area;
      if (c.area > maxA) maxA = c.area;
      if (c.area < minA) minA = c.area;
    }
    const s2 = side * side;
    const sum2 = sum * sum;
    if (sum2 <= 0 || minA <= 0) return Number.POSITIVE_INFINITY;
    return Math.max((s2 * maxA) / sum2, sum2 / (s2 * minA));
  };

  const commitRow = (entries: typeof scaled): void => {
    const areaSum = entries.reduce((s, e) => s + e.area, 0);
    if (rw >= rh) {
      const colW = rh > 0 ? areaSum / rh : 0;
      let cy = ry;
      for (const e of entries) {
        const ch = colW > 0 ? e.area / colW : 0;
        rects.push({ x: rx, y: cy, w: colW, h: ch, item: e.item, value: e.raw });
        cy += ch;
      }
      rx += colW;
      rw = Math.max(0, rw - colW);
    } else {
      const rowH = rw > 0 ? areaSum / rw : 0;
      let cx = rx;
      for (const e of entries) {
        const cw = rowH > 0 ? e.area / rowH : 0;
        rects.push({ x: cx, y: ry, w: cw, h: rowH, item: e.item, value: e.raw });
        cx += cw;
      }
      ry += rowH;
      rh = Math.max(0, rh - rowH);
    }
  };

  for (const entry of scaled) {
    const side = Math.min(rw, rh);
    if (row.length === 0) {
      row.push(entry);
    } else if (worstAspect(row.concat(entry), side) <= worstAspect(row, side)) {
      row.push(entry);
    } else {
      commitRow(row);
      row = [entry];
    }
  }
  if (row.length) commitRow(row);
  return rects;
}

/**
 * Multi-level horizontal icicle / flame layout for inspecting hierarchy depth at a glance.
 */
export function computeIcicleLayout(
  root: TreeNode,
  width: number,
  height: number,
  metric: MapMetric,
  windowIdx = 2,
  maxLevels = 5
): IcicleRect[] {
  if (width <= 0 || height <= 0) return [];
  const rootVal = Math.max(
    getMetricValue(root, metric, windowIdx),
    (root.children || []).reduce((acc, c) => acc + getMetricValue(c, metric, windowIdx), 0)
  );
  if (rootVal <= 0) return [];

  const rowH = height / maxLevels;
  const rects: IcicleRect[] = [];

  const visit = (node: TreeNode, x: number, w: number, depth: number): void => {
    if (depth >= maxLevels || w < 1.5) return;
    const val = getMetricValue(node, metric, windowIdx);
    rects.push({
      x,
      y: depth * rowH,
      w,
      h: rowH,
      depth,
      item: node,
      value: val,
      shareOfRoot: rootVal > 0 ? val / rootVal : 0,
    });
    if (!node.is_dir || !node.children || node.children.length === 0 || depth + 1 >= maxLevels) return;
    const kids = node.children
      .map((child) => ({ child, v: getMetricValue(child, metric, windowIdx) }))
      .filter((k) => k.v > 0)
      .sort((a, b) => b.v - a.v);
    const kidsSum = kids.reduce((acc, k) => acc + k.v, 0);
    const denom = Math.max(val, kidsSum, 1);
    let cx = x;
    for (const k of kids) {
      const kw = (k.v / denom) * w;
      if (kw >= 1.5) {
        visit(k.child, cx, kw, depth + 1);
      }
      cx += kw;
    }
  };

  visit(root, 0, width, 0);
  return rects;
}

/**
 * Deterministic client-side path & string redactor for visual privacy mode & exports.
 */
export function redactDisplayPath(
  rawPath: string,
  enabled: boolean,
  homePath = '',
  sensitivePatterns: RegExp[] = DEFAULT_SENSITIVE_REGEXES
): string {
  if (!enabled || !rawPath) return rawPath;
  let out = rawPath;
  if (homePath && homePath !== '/' && out.startsWith(homePath)) {
    out = `/home/user${out.slice(homePath.length)}`;
  } else {
    out = out.replace(/^\/home\/[^/]+/, '/home/user');
  }
  for (const rx of sensitivePatterns) {
    out = out.replace(rx, '[redacted]');
  }
  return out;
}

export const DEFAULT_SENSITIVE_REGEXES: RegExp[] = [
  /(\/\.ssh\/)[^/]+/g,
  /(\/\.gnupg\/)[^/]+/g,
  /(\/\.aws\/)[^/]+/g,
  /(\/\.kube\/)[^/]+/g,
  /(\/\.password-store\/)[^/]+/g,
  /(\/\.config\/google-chrome\/[^/]+\/)Cookies[^/]*/gi,
  /(\/\.mozilla\/firefox\/)[^/]+/g,
];

export function formatCsvCell(value: string | number | boolean | null | undefined): string {
  const s = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}
