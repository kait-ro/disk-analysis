import { useMemo, useState } from 'react';
import type { FileEntry, RecentMode, ScanPayload } from '../shared/types';
import { formatAge, formatBytes, WINDOWS_DAYS } from '../shared/treemap';
import { AgeHistogram } from './AgeHistogram';

interface RecentGrowthViewProps {
  data: ScanPayload;
  baseUnit: 1024 | 1000;
  onDrillPath: (path: string) => void;
  onInspectFile: (file: FileEntry) => void;
  onCopy: (text: string, msg?: string) => void;
}

export function RecentGrowthView({
  data,
  baseUnit,
  onDrillPath,
  onInspectFile,
  onCopy,
}: RecentGrowthViewProps) {
  const [windowIdx, setWindowIdx] = useState(2); // 7d default
  const [mode, setMode] = useState<RecentMode>('x');
  const [collapseAncestors, setCollapseAncestors] = useState(true);
  const [histMode, setHistMode] = useState<'bytes' | 'files'>('bytes');

  const growingDirs = useMemo(() => {
    const rKey = `recent_${mode}` as const;
    const lKey = `leaf_${mode}` as const;
    return data.recent_dirs
      .filter((d) => (d[rKey][windowIdx] || 0) > 0 && (!collapseAncestors || d[lKey][windowIdx]))
      .sort((a, b) => (b[rKey][windowIdx] || 0) - (a[rKey][windowIdx] || 0))
      .slice(0, 60);
  }, [data.recent_dirs, mode, windowIdx, collapseAncestors]);

  const recentFiles = useMemo(() => {
    const cutoff = data.generated_at - WINDOWS_DAYS[windowIdx] * 86400;
    const src = data.recent_files[mode] || [];
    return src
      .filter((f) => {
        const ts = mode === 'm' ? f.mtime : mode === 'c' ? f.ctime : Math.max(f.mtime, f.ctime);
        return ts >= cutoff;
      })
      .slice(0, 80);
  }, [data.recent_files, data.generated_at, mode, windowIdx]);

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Recent filesystem activity</h2>
            <p className="text-xs text-[#808090]">
              Unpacks and package installs may preserve old mtime while updating ctime — compare modes when tracing sudden drops
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={windowIdx}
              onChange={(e) => setWindowIdx(Number(e.target.value))}
              className="h-8 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee]"
              aria-label="Time window"
            >
              {WINDOWS_DAYS.map((d, idx) => (
                <option key={d} value={idx}>
                  Last {d} day{d > 1 ? 's' : ''}
                </option>
              ))}
            </select>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as RecentMode)}
              className="h-8 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 text-xs text-[#e8e8ee]"
              aria-label="Timestamp mode"
            >
              <option value="x">max(mtime, ctime)</option>
              <option value="m">mtime only (content writes)</option>
              <option value="c">ctime only (inode changes)</option>
            </select>
            <button
              type="button"
              onClick={() => setCollapseAncestors((v) => !v)}
              className={`h-8 rounded-md border px-3 text-xs transition-colors whitespace-nowrap ${
                collapseAncestors
                  ? 'border-[#d71921] bg-[#d71921]/14 text-white'
                  : 'border-[#26262e] bg-[#18181d] text-[#9393a2]'
              }`}
            >
              Collapse ancestors
            </button>
          </div>
        </div>
      </div>

      <AgeHistogram buckets={data.age_buckets} baseUnit={baseUnit} mode={histMode} onModeChange={setHistMode} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <h3 className="mb-3 text-sm font-semibold text-white">Top growing directories</h3>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-xs tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                  <th className="py-2 pr-3 font-medium">Directory</th>
                  <th className="px-2 py-2 text-right font-medium">Recent</th>
                  <th className="px-2 py-2 text-right font-medium">Total</th>
                  <th className="py-2 pl-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {growingDirs.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-[#70707f]">
                      No directories changed within this window.
                    </td>
                  </tr>
                ) : (
                  growingDirs.map((dir) => {
                    const rBytes = dir[`recent_${mode}`][windowIdx] || 0;
                    return (
                      <tr key={dir.path} className="h-9 hover:bg-[#17171d]">
                        <td className="max-w-[300px] truncate py-1.5 pr-3" title={dir.path}>
                          <button
                            type="button"
                            onClick={() => onDrillPath(dir.path)}
                            className="text-left text-[#e8e8ee] hover:text-white hover:underline"
                          >
                            {dir.path}
                          </button>
                        </td>
                        <td className="px-2 py-1.5 text-right font-medium text-[#ff6b71] whitespace-nowrap">
                          {formatBytes(rBytes, baseUnit)}
                        </td>
                        <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">
                          {formatBytes(dir.alloc, baseUnit)}
                        </td>
                        <td className="py-1.5 pl-2 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => onCopy(dir.path, 'Path copied')}
                            className="rounded border border-[#26262e] bg-[#18181d] px-2 py-0.5 text-[10px] text-[#c8c8d4] hover:border-[#d71921]"
                          >
                            Copy
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <h3 className="mb-3 text-sm font-semibold text-white">Largest recent files</h3>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-xs tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                  <th className="py-2 pr-3 font-medium">File</th>
                  <th className="px-2 py-2 text-right font-medium">Size</th>
                  <th className="px-2 py-2 text-right font-medium">Age</th>
                  <th className="py-2 pl-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {recentFiles.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-[#70707f]">
                      No large recent files matched this window.
                    </td>
                  </tr>
                ) : (
                  recentFiles.map((f) => {
                    const ts = mode === 'm' ? f.mtime : mode === 'c' ? f.ctime : Math.max(f.mtime, f.ctime);
                    return (
                      <tr key={f.path} className="h-9 hover:bg-[#17171d]">
                        <td className="max-w-[300px] truncate py-1.5 pr-3" title={f.path}>
                          <button
                            type="button"
                            onClick={() => onInspectFile(f)}
                            className="text-left text-[#e8e8ee] hover:text-white hover:underline"
                          >
                            {f.path}
                          </button>
                        </td>
                        <td className="px-2 py-1.5 text-right text-white whitespace-nowrap">
                          {formatBytes(f.alloc, baseUnit)}
                        </td>
                        <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">
                          {formatAge(ts)}
                        </td>
                        <td className="py-1.5 pl-2 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => onCopy(f.path, 'Path copied')}
                            className="rounded border border-[#26262e] bg-[#18181d] px-2 py-0.5 text-[10px] text-[#c8c8d4] hover:border-[#d71921]"
                          >
                            Copy
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
