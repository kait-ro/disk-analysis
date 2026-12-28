import { useState } from 'react';
import { ArrowUpRight } from 'lucide-react';
import type { FileEntry, ScanPayload, ViewId } from '../shared/types';
import { formatAge, formatBytes } from '../shared/treemap';
import { AgeHistogram } from './AgeHistogram';

interface OverviewViewProps {
  data: ScanPayload;
  baseUnit: 1024 | 1000;
  onNavigate: (view: ViewId) => void;
  onScanMount: (mount: string) => void;
  onInspectFile: (file: FileEntry) => void;
  onDrillPath: (path: string) => void;
}

export function OverviewView({
  data,
  baseUnit,
  onNavigate,
  onScanMount,
  onInspectFile,
  onDrillPath,
}: OverviewViewProps) {
  const [histMode, setHistMode] = useState<'bytes' | 'files'>('bytes');
  const topDirs = (data.tree.children || [])
    .filter((c) => c.is_dir && !c.is_bucket)
    .sort((a, b) => b.alloc - a.alloc)
    .slice(0, 8);
  const topFiles = data.top_files.slice(0, 8);
  const topExts = data.extensions.slice(0, 8);
  const totalBytes = Math.max(1, data.bytes_scanned);

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="text-[20px] text-[#808090]">Allocated total</div>
          <div className="mt-1.5 font-mono text-[28px] font-semibold tabular-nums text-white">
            {formatBytes(data.bytes_scanned, baseUnit)}
          </div>
          <div className="mt-1 font-mono text-[20px] tabular-nums text-[#70707f]">
            Apparent: {formatBytes(data.apparent_scanned, baseUnit)}
          </div>
        </div>
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="text-[20px] text-[#808090]">Entries indexed</div>
          <div className="mt-1.5 font-mono text-[28px] font-semibold tabular-nums text-white">
            {data.files_scanned.toLocaleString()}
          </div>
          <div className="mt-1 font-mono text-[20px] tabular-nums text-[#70707f]">
            {data.dirs_scanned.toLocaleString()} dirs · {data.symlinks_scanned.toLocaleString()} links
          </div>
        </div>
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="text-[20px] text-[#808090]">Hidden dot-entries</div>
          <div className="mt-1.5 font-mono text-[28px] font-semibold tabular-nums text-white">
            {formatBytes(data.hidden_alloc, baseUnit)}
          </div>
          <div className="mt-1 font-mono text-[20px] tabular-nums text-[#70707f]">
            {data.hidden_files_count.toLocaleString()} hidden files
          </div>
        </div>
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="text-[20px] text-[#808090]">Hygiene findings</div>
          <div className="mt-1.5 font-mono text-[28px] font-semibold tabular-nums text-white">
            {(data.broken_symlinks_count + data.sparse_files_count).toLocaleString()}
          </div>
          <div className="mt-1 font-mono text-[20px] tabular-nums text-[#70707f]">
            {data.broken_symlinks_count} broken · {data.empty_dirs_count} empty
          </div>
        </div>
      </div>

      <AgeHistogram buckets={data.age_buckets} baseUnit={baseUnit} mode={histMode} onModeChange={setHistMode} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[22px] font-semibold text-white">Largest directories</h3>
            <button
              type="button"
              onClick={() => onNavigate('map')}
              className="inline-flex items-center gap-1 text-[20px] text-[#9393a2] hover:text-white"
            >
              <span>Open map</span>
              <ArrowUpRight className="h-4 w-4" />
            </button>
          </div>
          {topDirs.length === 0 ? (
            <div className="py-8 text-center text-[20px] text-[#70707f]">No subdirectories found at this root.</div>
          ) : (
            <div className="divide-y divide-[#1e1e25] font-mono text-[20px] tabular-nums">
              {topDirs.map((dir) => {
                const pct = (dir.alloc / totalBytes) * 100;
                return (
                  <button
                    key={dir.path}
                    type="button"
                    onClick={() => onDrillPath(dir.path)}
                    className="flex w-full items-center justify-between gap-4 py-2.5 text-left transition-colors hover:bg-[#17171c]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[#e8e8ee]">{dir.name}</div>
                      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-sm bg-[#1f1f27]">
                        <div
                          className={`h-full ${pct >= 25 ? 'bg-[#d71921]' : 'bg-[#636372]'}`}
                          style={{ width: `${Math.min(100, pct).toFixed(1)}%` }}
                        />
                      </div>
                    </div>
                    <div className="shrink-0 text-right">
                      <div className="font-medium text-white">{formatBytes(dir.alloc, baseUnit)}</div>
                      <div className="text-[20px] text-[#70707f]">
                        {pct.toFixed(1)}%
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[22px] font-semibold text-white">Largest files</h3>
            <button
              type="button"
              onClick={() => onNavigate('inspector')}
              className="inline-flex items-center gap-1 text-[20px] text-[#9393a2] hover:text-white"
            >
              <span>Inspect all</span>
              <ArrowUpRight className="h-4 w-4" />
            </button>
          </div>
          {topFiles.length === 0 ? (
            <div className="py-8 text-center text-[20px] text-[#70707f]">No regular files indexed.</div>
          ) : (
            <div className="divide-y divide-[#1e1e25] font-mono text-[20px] tabular-nums">
              {topFiles.map((file) => (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => onInspectFile(file)}
                  className="flex w-full items-center justify-between gap-4 py-2.5 text-left transition-colors hover:bg-[#17171c]"
                >
                  <div className="min-w-0">
                    <div className="truncate text-[#e8e8ee]">{file.name}</div>
                    <div className="truncate text-[20px] text-[#70707f]">{file.path}</div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-medium text-white">{formatBytes(file.alloc, baseUnit)}</div>
                    <div className="text-[20px] text-[#70707f]">{formatAge(file.mtime)}</div>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[22px] font-semibold text-white">Extension footprint</h3>
            <button
              type="button"
              onClick={() => onNavigate('inspector')}
              className="text-[20px] text-[#9393a2] hover:text-white"
            >
              Filter
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-[20px] tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[#70707f]">
                  <th className="py-2 pr-3 font-medium">Extension</th>
                  <th className="px-2 py-2 text-right font-medium">Allocated</th>
                  <th className="px-2 py-2 text-right font-medium">Share</th>
                  <th className="py-2 pl-2 text-right font-medium">Files</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e1e25]">
                {topExts.map((ext) => {
                  const pct = (ext.alloc / totalBytes) * 100;
                  return (
                    <tr key={ext.ext} className="hover:bg-[#16161c]">
                      <td className="py-2.5 pr-3 text-[#e8e8ee]">{ext.ext}</td>
                      <td className="px-2 py-2.5 text-right text-white whitespace-nowrap">{formatBytes(ext.alloc, baseUnit)}</td>
                      <td className="px-2 py-2.5 text-right text-[#9393a2] whitespace-nowrap">{pct.toFixed(1)}%</td>
                      <td className="py-2.5 pl-2 text-right text-[#70707f] whitespace-nowrap">{ext.files.toLocaleString()}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[22px] font-semibold text-white">Detected host & mounts</h3>
            <span className="font-mono text-[20px] text-[#70707f]">{data.host.distro}</span>
          </div>
          <div className="mb-3 text-[20px] text-[#9393a2]">
            {data.host.arch} · Kernel {data.host.kernel} · {data.host.package_managers.length} pkg mgr
          </div>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-[20px] tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[#70707f]">
                  <th className="py-2 pr-3 font-medium">Mount</th>
                  <th className="px-2 py-2 font-medium">FS</th>
                  <th className="px-2 py-2 text-right font-medium">Used</th>
                  <th className="py-2 pl-2 text-right font-medium">Avail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e1e25]">
                {data.mounts.map((m) => (
                  <tr
                    key={m.mount}
                    onClick={() => onScanMount(m.mount)}
                    className="cursor-pointer transition-colors hover:bg-[#17171d]"
                  >
                    <td className="py-2.5 pr-3 text-[#e8e8ee]">{m.mount}</td>
                    <td className="px-2 py-2.5 text-[#70707f]">{m.fstype}</td>
                    <td className="px-2 py-2.5 text-right text-white whitespace-nowrap">{formatBytes(m.used, baseUnit)}</td>
                    <td className="py-2.5 pl-2 text-right text-[#9393a2] whitespace-nowrap">{formatBytes(m.avail, baseUnit)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
