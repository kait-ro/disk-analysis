import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { DuplicateStatus, ScanPayload } from '../shared/types';
import { formatAge, formatBytes } from '../shared/treemap';

interface HygieneViewProps {
  data: ScanPayload;
  rawRootPath: string;
  baseUnit: 1024 | 1000;
  redactActive: boolean;
  onCopy: (text: string, msg?: string) => void;
  onError: (msg: string) => void;
}

export function HygieneView({ data, rawRootPath, baseUnit, redactActive, onCopy, onError }: HygieneViewProps) {
  const [dupStatus, setDupStatus] = useState<DuplicateStatus | null>(null);
  const [minSizeMB, setMinSizeMB] = useState(1);

  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const res = await api.getDuplicates(redactActive);
        if (active) setDupStatus(res);
      } catch {
        // ignore transient poll error
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      if (dupStatus?.running) void poll();
    }, 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [dupStatus?.running, redactActive]);

  const startDuplicateScan = async () => {
    try {
      await api.startDuplicates(rawRootPath || data.root_path, Math.round(minSizeMB * 1024 * 1024));
      const res = await api.getDuplicates(redactActive);
      setDupStatus(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Unable to start duplicate scan');
    }
  };

  const cancelDuplicateScan = async () => {
    try {
      await api.cancelDuplicates();
      const res = await api.getDuplicates(redactActive);
      setDupStatus(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Unable to cancel duplicate scan');
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-[22px] font-semibold text-white">Opt-in duplicate candidate finder</h2>
            <p className="mt-1 text-[20px] text-[#808090]">
              Two-stage read-only SHA-256 verification. Sensitive credential paths are skipped automatically.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={minSizeMB}
              onChange={(e) => setMinSizeMB(Number(e.target.value))}
              className="h-11 rounded-md border border-[#26262e] bg-[#18181d] px-3 text-[20px] text-[#e8e8ee]"
              aria-label="Minimum file size"
            >
              <option value={0.01}>≥ 10 KiB</option>
              <option value={0.1}>≥ 100 KiB</option>
              <option value={1}>≥ 1 MiB</option>
              <option value={10}>≥ 10 MiB</option>
              <option value={50}>≥ 50 MiB</option>
            </select>
            {dupStatus?.running ? (
              <button
                type="button"
                onClick={cancelDuplicateScan}
                className="h-11 rounded-md border border-[#26262e] bg-[#18181d] px-4 text-[20px] text-white hover:border-[#d71921]"
              >
                Cancel
              </button>
            ) : (
              <button
                type="button"
                onClick={startDuplicateScan}
                className="h-11 rounded-md bg-[#d71921] px-4 text-[20px] font-semibold text-white hover:bg-[#b8151c]"
              >
                Find duplicates
              </button>
            )}
          </div>
        </div>

        {dupStatus && (dupStatus.running || dupStatus.done || dupStatus.error) && (
          <div className="mt-4 border-t border-[#26262e] pt-3">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-[20px] tabular-nums text-[#9393a2]">
              <span>Phase: <strong className="text-white">{dupStatus.phase}</strong></span>
              <span>Candidates: <strong className="text-white">{dupStatus.candidates_found}</strong></span>
              <span>Hashed: <strong className="text-white">{dupStatus.files_hashed}</strong></span>
              <span>Groups: <strong className="text-white">{dupStatus.groups_found}</strong></span>
              <span>Overlap: <strong className="text-[#ff6b71]">{formatBytes(dupStatus.reclaimable_total, baseUnit)}</strong></span>
              {dupStatus.skipped_sensitive > 0 && (
                <span>Skipped: <strong className="text-[#d97706]">{dupStatus.skipped_sensitive}</strong></span>
              )}
              <span>{dupStatus.elapsed_s}s</span>
            </div>

            {dupStatus.error && (
              <div className="mt-2 text-[20px] text-[#d97706]">{dupStatus.error}</div>
            )}

            {dupStatus.groups.length > 0 ? (
              <div className="mt-3 space-y-2.5">
                {dupStatus.groups.map((grp) => (
                  <div key={grp.hash} className="rounded-md border border-[#26262e] bg-[#16161b] p-3.5">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[20px] tabular-nums">
                      <span className="text-[#9393a2]">
                        SHA-256 <span className="text-white">{grp.hash}</span> · {grp.count} copies · {formatBytes(grp.size, baseUnit)} each
                      </span>
                      <span className="font-medium text-[#ff6b71]">
                        {formatBytes(grp.reclaimable, baseUnit)} duplicated
                      </span>
                    </div>
                    <div className="space-y-1.5">
                      {grp.paths.map((p) => (
                        <div key={p} className="flex items-center justify-between gap-3 font-mono text-[20px] text-[#c8c8d4]">
                          <span className="truncate" title={p}>{p}</span>
                          <button
                            type="button"
                            onClick={() => onCopy(p, 'Path copied')}
                            className="shrink-0 text-[20px] text-[#808090] hover:text-white"
                          >
                            Copy
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              dupStatus.done && (
                <div className="mt-3 text-[20px] text-[#808090]">
                  No byte-identical duplicate files found above this size threshold.
                </div>
              )
            )}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-[22px] font-semibold text-white">Broken symlinks</h3>
            <span className="font-mono text-[20px] tabular-nums text-[#808090]">
              {data.broken_symlinks_count.toLocaleString()} found
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-[20px] tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[#808090]">
                  <th className="py-2 pr-3 font-medium">Link path</th>
                  <th className="px-2 py-2 font-medium">Missing target</th>
                  <th className="py-2 pl-2 text-right font-medium">Age</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {data.broken_symlinks.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-8 text-center text-[#70707f]">
                      No broken symlinks detected in scan root.
                    </td>
                  </tr>
                ) : (
                  data.broken_symlinks.map((sym) => (
                    <tr key={sym.path} className="hover:bg-[#17171d]">
                      <td className="max-w-[240px] truncate py-2.5 pr-3 text-[#e8e8ee]" title={sym.path}>
                        {sym.path}
                      </td>
                      <td className="max-w-[220px] truncate px-2 py-2.5 text-[#d97706]" title={sym.target}>
                        {sym.target}
                      </td>
                      <td className="py-2.5 pl-2 text-right text-[#808090] whitespace-nowrap">
                        {formatAge(sym.mtime)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-[22px] font-semibold text-white">Empty directories</h3>
            <span className="font-mono text-[20px] tabular-nums text-[#808090]">
              {data.empty_dirs_count.toLocaleString()} found
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-[20px] tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[#808090]">
                  <th className="py-2 pr-3 font-medium">Directory path</th>
                  <th className="px-2 py-2 text-right font-medium">Modified</th>
                  <th className="py-2 pl-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {data.empty_dirs.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-8 text-center text-[#70707f]">
                      No empty directories detected.
                    </td>
                  </tr>
                ) : (
                  data.empty_dirs.slice(0, 80).map((ed) => (
                    <tr key={ed.path} className="hover:bg-[#17171d]">
                      <td className="max-w-[280px] truncate py-2.5 pr-3 text-[#c8c8d4]" title={ed.path}>
                        {ed.path}
                      </td>
                      <td className="px-2 py-2.5 text-right text-[#808090] whitespace-nowrap">
                        {formatAge(ed.mtime)}
                      </td>
                      <td className="py-2.5 pl-2 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onCopy(ed.path, 'Path copied')}
                          className="rounded border border-[#26262e] bg-[#18181d] px-2.5 py-1 text-[20px] text-[#c8c8d4] hover:border-[#d71921]"
                        >
                          Copy
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {data.top_sparse_files.length > 0 && (
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <h3 className="mb-3 text-[22px] font-semibold text-white">Sparse files (apparent exceeds allocated)</h3>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-[20px] tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[#808090]">
                  <th className="py-2 pr-3 font-medium">File path</th>
                  <th className="px-2 py-2 text-right font-medium">Allocated</th>
                  <th className="px-2 py-2 text-right font-medium">Apparent</th>
                  <th className="py-2 pl-2 text-right font-medium">Sparse delta</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {data.top_sparse_files.map((sf) => (
                  <tr key={sf.path} className="hover:bg-[#17171d]">
                    <td className="max-w-[420px] truncate py-2.5 pr-3 text-[#e8e8ee]" title={sf.path}>
                      {sf.path}
                    </td>
                    <td className="px-2 py-2.5 text-right text-white whitespace-nowrap">{formatBytes(sf.alloc, baseUnit)}</td>
                    <td className="px-2 py-2.5 text-right text-[#a0a0b0] whitespace-nowrap">{formatBytes(sf.app, baseUnit)}</td>
                    <td className="py-2.5 pl-2 text-right text-[#d97706] whitespace-nowrap">{formatBytes(sf.sparse_delta ?? 0, baseUnit)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
