import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUp, ChevronRight, Copy, ExternalLink, Info } from 'lucide-react';
import type { MapColorMode, MapLayoutMode, MapMetric, TreeNode } from '../shared/types';
import {
  computeIcicleLayout,
  computeSquarifiedTreemap,
  formatAge,
  formatBytes,
  getMetricValue,
  getTileColor,
  WINDOWS_DAYS,
} from '../shared/treemap';

interface TreemapViewProps {
  currentNode: TreeNode;
  stack: TreeNode[];
  baseUnit: 1024 | 1000;
  allowOpen: boolean;
  redactActive: boolean;
  onJumpToStackIndex: (idx: number) => void;
  onGoUp: () => void;
  onDrillDir: (node: TreeNode) => void;
  onExpandBucket: (dirPath: string) => void;
  onInspectNode: (node: TreeNode) => void;
  onCopy: (text: string, msg?: string) => void;
  onOpenExternal: (path: string) => void;
}

type SortKey = 'name' | 'alloc' | 'app' | 'files' | 'recent' | 'mtime';

export function TreemapView({
  currentNode,
  stack,
  baseUnit,
  allowOpen,
  redactActive,
  onJumpToStackIndex,
  onGoUp,
  onDrillDir,
  onExpandBucket,
  onInspectNode,
  onCopy,
  onOpenExternal,
}: TreemapViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 960, height: 420 });
  const [layoutMode, setLayoutMode] = useState<MapLayoutMode>('treemap');
  const [metric, setMetric] = useState<MapMetric>('alloc');
  const [colorMode, setColorMode] = useState<MapColorMode>('recent');
  const [windowIdx, setWindowIdx] = useState(2);
  const [filter, setFilter] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('alloc');
  const [sortDir, setSortDir] = useState<-1 | 1>(-1);
  const [hoverInfo, setHoverInfo] = useState<{
    x: number;
    y: number;
    item: TreeNode;
    value: number;
    pct: number;
  } | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const measure = () => {
      const r = el.getBoundingClientRect();
      if (r.width > 20 && r.height > 20) {
        setSize({ width: r.width, height: r.height });
      }
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const filteredChildren = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const raw = currentNode.children || [];
    if (!q) return raw;
    return raw.filter((c) => c.name.toLowerCase().includes(q));
  }, [currentNode.children, filter]);

  const sortedRows = useMemo(() => {
    return [...filteredChildren].sort((a, b) => {
      if (sortKey === 'name') {
        const av = a.name.toLowerCase();
        const bv = b.name.toLowerCase();
        return av < bv ? -sortDir : av > bv ? sortDir : 0;
      }
      const getVal = (n: TreeNode) => {
        if (sortKey === 'app') return n.app || 0;
        if (sortKey === 'files') return n.files || 0;
        if (sortKey === 'recent') return n.recent_x?.[windowIdx] || 0;
        if (sortKey === 'mtime') return n.mtime_max || 0;
        return n.alloc || 0;
      };
      return (getVal(a) - getVal(b)) * sortDir;
    });
  }, [filteredChildren, sortKey, sortDir, windowIdx]);

  const metricPairs = useMemo(() => {
    return filteredChildren
      .map((item) => ({ item, value: getMetricValue(item, metric, windowIdx) }))
      .filter((p) => p.value > 0);
  }, [filteredChildren, metric, windowIdx]);

  const totalMetric = useMemo(() => metricPairs.reduce((s, p) => s + p.value, 0), [metricPairs]);
  const maxMetric = useMemo(() => Math.max(1, ...metricPairs.map((p) => p.value)), [metricPairs]);

  const treemapRects = useMemo(() => {
    if (layoutMode !== 'treemap') return [];
    return computeSquarifiedTreemap(metricPairs, size.width, size.height, currentNode.path, 48);
  }, [layoutMode, metricPairs, size.width, size.height, currentNode.path]);

  const icicleRects = useMemo(() => {
    if (layoutMode !== 'icicle') return [];
    return computeIcicleLayout(currentNode, size.width, size.height, metric, windowIdx, 5);
  }, [layoutMode, currentNode, size.width, size.height, metric, windowIdx]);

  const formatMetric = (val: number) => (metric === 'files' ? `${val.toLocaleString()} files` : formatBytes(val, baseUnit));

  const toggleSort = (k: SortKey) => {
    if (sortKey === k) setSortDir((d) => (d === -1 ? 1 : -1));
    else {
      setSortKey(k);
      setSortDir(k === 'name' ? 1 : -1);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-1 font-mono text-xs">
            {stack.map((node, idx) => (
              <div key={`${node.path}-${idx}`} className="flex items-center gap-1">
                {idx > 0 && <ChevronRight className="h-3.5 w-3.5 text-[#555563]" />}
                <button
                  type="button"
                  onClick={() => onJumpToStackIndex(idx)}
                  className={`max-w-[200px] truncate rounded border px-2 py-1 transition-colors ${
                    idx === stack.length - 1
                      ? 'border-[#d71921] bg-[#d71921]/14 text-white'
                      : 'border-[#26262e] bg-[#18181d] text-[#a0a0b0] hover:border-[#424252] hover:text-white'
                  }`}
                >
                  {idx === 0 ? node.path : node.name}
                </button>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onGoUp}
              disabled={stack.length <= 1}
              className="inline-flex h-8 items-center gap-1 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee] hover:border-[#d71921] disabled:opacity-40 whitespace-nowrap"
            >
              <ArrowUp className="h-3.5 w-3.5" />
              <span>Up</span>
            </button>
            <button
              type="button"
              onClick={() => onCopy(currentNode.path, 'Path copied')}
              className="inline-flex h-8 items-center gap-1 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee] hover:border-[#d71921] whitespace-nowrap"
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Copy</span>
            </button>
            {allowOpen && !redactActive && (
              <button
                type="button"
                onClick={() => onOpenExternal(currentNode.path)}
                className="inline-flex h-8 items-center gap-1 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee] hover:border-[#d71921] whitespace-nowrap"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                <span>Open</span>
              </button>
            )}
          </div>
        </div>

        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-y border-[#26262e] py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center rounded-md border border-[#26262e] bg-[#18181d] p-0.5">
              <button
                type="button"
                onClick={() => setLayoutMode('treemap')}
                className={`rounded px-2.5 py-1 text-xs transition-colors whitespace-nowrap ${
                  layoutMode === 'treemap' ? 'bg-[#2a2a34] font-medium text-white' : 'text-[#808090] hover:text-white'
                }`}
              >
                Treemap
              </button>
              <button
                type="button"
                onClick={() => setLayoutMode('icicle')}
                className={`rounded px-2.5 py-1 text-xs transition-colors whitespace-nowrap ${
                  layoutMode === 'icicle' ? 'bg-[#2a2a34] font-medium text-white' : 'text-[#808090] hover:text-white'
                }`}
              >
                Icicle
              </button>
            </div>

            <select
              value={metric}
              onChange={(e) => setMetric(e.target.value as MapMetric)}
              className="h-8 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee]"
              aria-label="Size metric"
            >
              <option value="alloc">Size: Allocated blocks</option>
              <option value="app">Size: Apparent bytes</option>
              <option value="files">Size: File / inode count</option>
              <option value="sparse">Size: Sparse gap (app − alloc)</option>
              <option value="recent_x">Recent: max(mtime, ctime)</option>
              <option value="recent_m">Recent: mtime only</option>
              <option value="recent_c">Recent: ctime only</option>
            </select>

            {metric.startsWith('recent_') && (
              <select
                value={windowIdx}
                onChange={(e) => setWindowIdx(Number(e.target.value))}
                className="h-8 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee]"
                aria-label="Recent window"
              >
                {WINDOWS_DAYS.map((d, idx) => (
                  <option key={d} value={idx}>
                    Last {d}d
                  </option>
                ))}
              </select>
            )}

            <select
              value={colorMode}
              onChange={(e) => setColorMode(e.target.value as MapColorMode)}
              className="h-8 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee]"
              aria-label="Color lens"
            >
              <option value="recent">Color: Growth velocity</option>
              <option value="age">Color: Last modified age</option>
              <option value="kind">Color: Entry kind</option>
              <option value="depth">Color: Hierarchy depth</option>
            </select>
          </div>

          <div className="text-[11px] text-[#787886]">
            {colorMode === 'age'
              ? 'Crimson <7d · Muted plum 7–90d · Slate >90d'
              : colorMode === 'kind'
                ? 'Slate dirs · Rose-gray files · Amber broken links'
                : 'Crimson highlights heavy recent writes'}
          </div>
        </div>

        <div
          ref={containerRef}
          className="relative h-[420px] w-full overflow-hidden rounded-md border border-[#26262e] bg-[#0b0b0e]"
          onMouseLeave={() => setHoverInfo(null)}
        >
          {layoutMode === 'treemap' ? (
            treemapRects.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-[#70707f]">
                No positive values match this filter or metric.
              </div>
            ) : (
              treemapRects.map((r, idx) => {
                if (r.w < 2 || r.h < 2) return null;
                const ratio = Math.pow(r.value / maxMetric, 0.5);
                const bg = getTileColor(r.item, ratio, colorMode, 0);
                const pct = totalMetric > 0 ? (r.value / totalMetric) * 100 : 0;
                return (
                  <button
                    key={`${r.item.path}-${r.item.name}-${idx}`}
                    type="button"
                    style={{
                      left: r.x,
                      top: r.y,
                      width: Math.max(1, r.w),
                      height: Math.max(1, r.h),
                      backgroundColor: bg,
                    }}
                    onMouseMove={(ev) =>
                      setHoverInfo({ x: ev.clientX, y: ev.clientY, item: r.item, value: r.value, pct })
                    }
                    onClick={() => {
                      setHoverInfo(null);
                      if (r.item.is_bucket) onExpandBucket(currentNode.path);
                      else if (r.item.is_dir) onDrillDir(r.item);
                      else onInspectNode(r.item);
                    }}
                    className="absolute flex flex-col justify-start overflow-hidden rounded-[2px] border border-[#09090b] p-1.5 text-left transition-opacity hover:z-10 hover:border-white hover:brightness-125"
                  >
                    {r.w >= 58 && r.h >= 22 && (
                      <span className="truncate font-mono text-[11px] font-medium text-[#f4f4f8]">
                        {r.item.is_dir ? '▸ ' : ''}
                        {r.item.name}
                      </span>
                    )}
                    {r.w >= 58 && r.h >= 38 && (
                      <span className="truncate font-mono text-[10px] tabular-nums text-white/75">
                        {formatMetric(r.value)} ({pct.toFixed(1)}%)
                      </span>
                    )}
                  </button>
                );
              })
            )
          ) : icicleRects.length === 0 ? (
            <div className="flex h-full items-center justify-center text-xs text-[#70707f]">
              No hierarchy data available for this metric.
            </div>
          ) : (
            icicleRects.map((r, idx) => {
              const pct = r.shareOfRoot * 100;
              const bg = getTileColor(r.item, Math.min(1, r.shareOfRoot), colorMode, r.depth);
              return (
                <button
                  key={`${r.item.path}-${r.depth}-${idx}`}
                  type="button"
                  style={{
                    left: r.x,
                    top: r.y,
                    width: Math.max(1, r.w),
                    height: Math.max(1, r.h - 2),
                    backgroundColor: bg,
                  }}
                  onMouseMove={(ev) =>
                    setHoverInfo({ x: ev.clientX, y: ev.clientY, item: r.item, value: r.value, pct })
                  }
                  onClick={() => {
                    setHoverInfo(null);
                    if (r.item.is_bucket) onExpandBucket(r.item.path);
                    else if (r.item.is_dir && r.depth > 0) onDrillDir(r.item);
                    else onInspectNode(r.item);
                  }}
                  className="absolute flex flex-col justify-center overflow-hidden rounded-[2px] border border-[#09090b] px-2 text-left hover:z-10 hover:border-white hover:brightness-125"
                >
                  {r.w >= 52 && (
                    <span className="truncate font-mono text-[11px] font-medium text-[#f4f4f8]">
                      {r.item.name}
                    </span>
                  )}
                  {r.w >= 80 && r.h >= 46 && (
                    <span className="truncate font-mono text-[10px] tabular-nums text-white/75">
                      {formatMetric(r.value)} · {pct.toFixed(1)}%
                    </span>
                  )}
                </button>
              );
            })
          )}
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-[#9393a2]">
            {sortedRows.length} entries · {formatBytes(currentNode.alloc, baseUnit)} allocated
          </div>
          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter current folder..."
            className="h-8 w-56 rounded-md border border-[#26262e] bg-[#18181d] px-3 text-xs text-white placeholder-[#6d6d7b]"
          />
        </div>

        <div className="mt-2 overflow-x-auto">
          <table className="w-full font-mono text-xs tabular-nums">
            <thead>
              <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                <th className="cursor-pointer py-2 pr-3 font-medium hover:text-white" onClick={() => toggleSort('name')}>
                  Name
                </th>
                <th className="cursor-pointer px-2 py-2 text-right font-medium hover:text-white" onClick={() => toggleSort('alloc')}>
                  Allocated
                </th>
                <th className="cursor-pointer px-2 py-2 text-right font-medium hover:text-white" onClick={() => toggleSort('app')}>
                  Apparent
                </th>
                <th className="cursor-pointer px-2 py-2 text-right font-medium hover:text-white" onClick={() => toggleSort('files')}>
                  Files
                </th>
                <th className="cursor-pointer px-2 py-2 text-right font-medium hover:text-white" onClick={() => toggleSort('recent')}>
                  {WINDOWS_DAYS[windowIdx]}d delta
                </th>
                <th className="cursor-pointer px-2 py-2 text-right font-medium hover:text-white" onClick={() => toggleSort('mtime')}>
                  Modified
                </th>
                <th className="py-2 pl-2 text-right font-medium">Owner</th>
                <th className="py-2 pl-2 text-right font-medium">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c1c23]">
              {sortedRows.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-[#70707f]">
                    Empty folder or no entries match filter.
                  </td>
                </tr>
              ) : (
                sortedRows.map((it, idx) => {
                  const pct = currentNode.alloc > 0 ? (it.alloc / currentNode.alloc) * 100 : 0;
                  const rec = it.recent_x?.[windowIdx] || 0;
                  const sparseDiff = Math.max(0, (it.app || 0) - (it.alloc || 0));
                  return (
                    <tr key={`${it.path}-${it.name}-${idx}`} className="h-10 transition-colors hover:bg-[#17171d]">
                      <td className="max-w-[360px] truncate py-2 pr-3">
                        <span className="mr-2 text-[10px] text-[#6d6d7b]">
                          {it.is_bucket ? 'sum' : it.is_dir ? 'dir' : it.kind === 'symlink' ? 'lnk' : 'file'}
                        </span>
                        {it.is_bucket ? (
                          <button
                            type="button"
                            onClick={() => onExpandBucket(currentNode.path)}
                            className="text-[#d97706] underline decoration-dotted hover:text-[#f59e0b]"
                          >
                            {it.name} (expand all)
                          </button>
                        ) : it.is_dir ? (
                          <button
                            type="button"
                            onClick={() => onDrillDir(it)}
                            className="text-[#e8e8ee] hover:text-white hover:underline"
                          >
                            {it.name}
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => onInspectNode(it)}
                            className="text-[#c8c8d4] hover:text-white"
                          >
                            {it.name}
                          </button>
                        )}
                        {it.broken_symlink && <span className="ml-2 text-[10px] text-[#d97706]">broken</span>}
                        {sparseDiff > 65536 && <span className="ml-2 text-[10px] text-[#d97706]">sparse</span>}
                      </td>
                      <td className="px-2 py-2 text-right text-white whitespace-nowrap">
                        {formatBytes(it.alloc, baseUnit)}
                        <span className="ml-1.5 text-[10px] text-[#6d6d7b]">{pct.toFixed(1)}%</span>
                      </td>
                      <td className="px-2 py-2 text-right text-[#9393a2] whitespace-nowrap">
                        {formatBytes(it.app, baseUnit)}
                      </td>
                      <td className="px-2 py-2 text-right text-[#9393a2] whitespace-nowrap">
                        {(it.files || 0).toLocaleString()}
                      </td>
                      <td className={`px-2 py-2 text-right whitespace-nowrap ${rec > 50 * 1024 * 1024 ? 'text-[#ff6b71]' : 'text-[#70707f]'}`}>
                        {rec > 0 ? formatBytes(rec, baseUnit) : '—'}
                      </td>
                      <td className="px-2 py-2 text-right text-[#808090] whitespace-nowrap">
                        {it.mtime_max ? formatAge(it.mtime_max) : '—'}
                      </td>
                      <td className="py-2 pl-2 text-right text-[#70707f] whitespace-nowrap">
                        {it.owner ?? '—'}
                      </td>
                      <td className="py-2 pl-2 text-right whitespace-nowrap">
                        {!it.is_bucket && (
                          <button
                            type="button"
                            onClick={() => onInspectNode(it)}
                            className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#26262e] bg-[#18181d] text-[#9393a2] hover:border-[#d71921] hover:text-white"
                            aria-label={`Inspect ${it.name}`}
                          >
                            <Info className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {hoverInfo && (
        <div
          className="pointer-events-none fixed z-50 max-w-sm rounded-md border border-[#d71921] bg-[#121216] px-3 py-2 font-mono text-[11px]"
          style={{
            left: Math.min(window.innerWidth - 360, hoverInfo.x + 14),
            top: Math.min(window.innerHeight - 130, hoverInfo.y + 14),
          }}
        >
          <div className="break-all font-semibold text-white">{hoverInfo.item.path}</div>
          <div className="mt-1 flex justify-between gap-6 text-[#9393a2]">
            <span>{formatMetric(hoverInfo.value)}</span>
            <span>{hoverInfo.pct.toFixed(1)}%</span>
          </div>
          <div className="text-[#70707f]">
            Alloc {formatBytes(hoverInfo.item.alloc, baseUnit)} · App {formatBytes(hoverInfo.item.app, baseUnit)} ·{' '}
            {(hoverInfo.item.files || 0).toLocaleString()} files
          </div>
        </div>
      )}
    </div>
  );
}
