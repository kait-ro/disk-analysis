import { useEffect, useState } from 'react';
import { Download, Info } from 'lucide-react';
import { api } from '../api/client';
import type { FileEntry, ScanPayload } from '../shared/types';
import { formatAge, formatBytes, formatCsvCell } from '../shared/treemap';

interface InspectorViewProps {
  data: ScanPayload;
  rawRootPath: string;
  baseUnit: 1024 | 1000;
  redactActive: boolean;
  onInspectFile: (file: FileEntry) => void;
  onCopy: (text: string, msg?: string) => void;
  onError: (msg: string) => void;
}

export function InspectorView({
  data,
  rawRootPath,
  baseUnit,
  redactActive,
  onInspectFile,
  onCopy,
  onError,
}: InspectorViewProps) {
  const [query, setQuery] = useState('');
  const [useRegex, setUseRegex] = useState(false);
  const [extFilter, setExtFilter] = useState('');
  const [minMiB, setMinMiB] = useState(0);
  const [sparseOnly, setSparseOnly] = useState(false);
  const [hiddenOnly, setHiddenOnly] = useState(false);
  const [hardlinkOnly, setHardlinkOnly] = useState(false);
  const [items, setItems] = useState<FileEntry[]>(data.top_files);
  const [totalMatched, setTotalMatched] = useState(data.top_files.length);
  const [loading, setLoading] = useState(false);
  const [queryError, setQueryError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(async () => {
      setLoading(true);
      setQueryError(null);
      try {
        const res = await api.querySubtree(
          {
            path: rawRootPath || undefined,
            q: query.trim() || undefined,
            regex: useRegex,
            ext: extFilter || undefined,
            min_bytes: minMiB > 0 ? minMiB * 1024 * 1024 : undefined,
            sparse: sparseOnly,
            hidden: hiddenOnly,
            hardlinked: hardlinkOnly,
            limit: 300,
          },
          redactActive
        );
        if (!active) return;
        setItems(res.items);
        setTotalMatched(res.total_matched);
      } catch (err) {
        if (!active) return;
        setQueryError(err instanceof Error ? err.message : 'Query failed');
      } finally {
        if (active) setLoading(false);
      }
    }, 180);

    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [rawRootPath, query, useRegex, extFilter, minMiB, sparseOnly, hiddenOnly, hardlinkOnly, redactActive]);

  const exportCsv = () => {
    const headers = ['path', 'allocated_bytes', 'apparent_bytes', 'sparse_delta', 'ext', 'owner', 'group', 'mode_octal', 'nlink', 'mtime'];
    const lines = [
      headers.join(','),
      ...items.map((f) =>
        [
          formatCsvCell(f.path),
          f.alloc,
          f.app,
          f.sparse_delta ?? 0,
          formatCsvCell(f.ext ?? ''),
          formatCsvCell(f.owner ?? ''),
          formatCsvCell(f.group ?? ''),
          formatCsvCell(f.mode_octal ?? ''),
          f.nlink ?? 1,
          Math.round(f.mtime),
        ].join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `disk-xray-inspector${redactActive ? '-redacted' : ''}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
    onCopy(`Exported ${items.length} rows to CSV`, `Exported ${items.length} rows`);
  };

  const handleExportJson = async () => {
    try {
      const jsonText = await api.exportJson(redactActive);
      const blob = new Blob([jsonText], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `disk-xray-scan${redactActive ? '-redacted' : ''}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      onCopy('Exported JSON report', redactActive ? 'Exported redacted JSON' : 'Exported JSON');
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Export failed');
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-[22px] font-semibold text-white">Flat file & subtree inspector</h2>
            <p className="text-[20px] text-[#808090]">
              Filter indexed descendants by pattern, extension, ownership, or storage traits
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={exportCsv}
              className="inline-flex h-11 items-center gap-2 rounded-md border border-[#26262e] bg-[#18181d] px-3.5 text-[20px] text-[#e8e8ee] hover:border-[#d71921] whitespace-nowrap"
            >
              <Download className="h-4 w-4" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex h-11 items-center gap-2 rounded-md border border-[#26262e] bg-[#18181d] px-3.5 text-[20px] text-[#e8e8ee] hover:border-[#d71921] whitespace-nowrap"
            >
              <Download className="h-4 w-4" />
              <span>Export JSON</span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-y border-[#26262e] py-3">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={useRegex ? 'Regex (e.g. \\.(log|tmp)$)' : 'Search path or filename...'}
            className="h-11 min-w-[240px] flex-1 rounded-md border border-[#26262e] bg-[#18181d] px-3 font-mono text-[20px] text-white placeholder-[#6d6d7b]"
          />
          <select
            value={extFilter}
            onChange={(e) => setExtFilter(e.target.value)}
            className="h-11 rounded-md border border-[#26262e] bg-[#18181d] px-3 font-mono text-[20px] text-[#e8e8ee]"
            aria-label="Filter by extension"
          >
            <option value="">All extensions</option>
            {data.extensions.slice(0, 35).map((e) => (
              <option key={e.ext} value={e.ext}>
                {e.ext} ({e.files})
              </option>
            ))}
          </select>
          <select
            value={minMiB}
            onChange={(e) => setMinMiB(Number(e.target.value))}
            className="h-11 rounded-md border border-[#26262e] bg-[#18181d] px-3 text-[20px] text-[#e8e8ee]"
            aria-label="Minimum size"
          >
            <option value={0}>Any size</option>
            <option value={1}>≥ 1 MiB</option>
            <option value={10}>≥ 10 MiB</option>
            <option value={50}>≥ 50 MiB</option>
            <option value={250}>≥ 250 MiB</option>
            <option value={1024}>≥ 1 GiB</option>
          </select>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[20px]">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setUseRegex((v) => !v)}
              className={`rounded-md border px-3 py-1.5 text-[20px] transition-colors ${
                useRegex ? 'border-[#d71921] bg-[#d71921]/14 text-white' : 'border-[#26262e] bg-[#18181d] text-[#9393a2]'
              }`}
            >
              Regex
            </button>
            <button
              type="button"
              onClick={() => setSparseOnly((v) => !v)}
              className={`rounded-md border px-3 py-1.5 text-[20px] transition-colors ${
                sparseOnly ? 'border-[#d71921] bg-[#d71921]/14 text-white' : 'border-[#26262e] bg-[#18181d] text-[#9393a2]'
              }`}
            >
              Sparse
            </button>
            <button
              type="button"
              onClick={() => setHiddenOnly((v) => !v)}
              className={`rounded-md border px-3 py-1.5 text-[20px] transition-colors ${
                hiddenOnly ? 'border-[#d71921] bg-[#d71921]/14 text-white' : 'border-[#26262e] bg-[#18181d] text-[#9393a2]'
              }`}
            >
              Hidden
            </button>
            <button
              type="button"
              onClick={() => setHardlinkOnly((v) => !v)}
              className={`rounded-md border px-3 py-1.5 text-[20px] transition-colors ${
                hardlinkOnly ? 'border-[#d71921] bg-[#d71921]/14 text-white' : 'border-[#26262e] bg-[#18181d] text-[#9393a2]'
              }`}
            >
              Hardlinked
            </button>
          </div>
          <div className="font-mono text-[20px] tabular-nums text-[#808090]">
            {loading ? 'Filtering...' : `${totalMatched.toLocaleString()} matched (showing ${items.length})`}
          </div>
        </div>

        {queryError && (
          <div className="mt-2 rounded-md border border-[#d97706]/50 bg-[#d97706]/10 px-3 py-2 text-[20px] text-[#f59e0b]">
            {queryError}
          </div>
        )}

        <div className="mt-3 overflow-x-auto">
          <table className="w-full font-mono text-[20px] tabular-nums">
            <thead>
              <tr className="border-b border-[#26262e] text-left text-[#808090]">
                <th className="py-2 pr-3 font-medium">Path</th>
                <th className="px-2 py-2 text-right font-medium">Allocated</th>
                <th className="px-2 py-2 text-right font-medium">Apparent</th>
                <th className="px-2 py-2 text-right font-medium">Mode</th>
                <th className="px-2 py-2 text-right font-medium">Owner</th>
                <th className="px-2 py-2 text-right font-medium">Links</th>
                <th className="px-2 py-2 text-right font-medium">Modified</th>
                <th className="py-2 pl-2 text-right font-medium">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c1c23]">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-[#70707f]">
                    No files matched these objective criteria.
                  </td>
                </tr>
              ) : (
                items.map((f) => {
                  const sparse = (f.sparse_delta ?? 0) > 65536;
                  return (
                    <tr key={f.path} className="hover:bg-[#17171d]">
                      <td className="max-w-[400px] truncate py-2.5 pr-3" title={f.path}>
                        <button
                          type="button"
                          onClick={() => onInspectFile(f)}
                          className="text-left text-[#e8e8ee] hover:text-white hover:underline"
                        >
                          {f.path}
                        </button>
                      </td>
                      <td className="px-2 py-2.5 text-right text-white whitespace-nowrap">
                        {formatBytes(f.alloc, baseUnit)}
                      </td>
                      <td className={`px-2 py-2.5 text-right whitespace-nowrap ${sparse ? 'text-[#d97706]' : 'text-[#808090]'}`}>
                        {formatBytes(f.app, baseUnit)}
                      </td>
                      <td className="px-2 py-2.5 text-right text-[#808090] whitespace-nowrap">
                        {f.mode_octal ?? '—'}
                      </td>
                      <td className="px-2 py-2.5 text-right text-[#808090] whitespace-nowrap">
                        {f.owner ?? '—'}
                      </td>
                      <td className="px-2 py-2.5 text-right text-[#70707f] whitespace-nowrap">
                        {f.nlink ?? 1}
                      </td>
                      <td className="px-2 py-2.5 text-right text-[#808090] whitespace-nowrap">
                        {formatAge(f.mtime)}
                      </td>
                      <td className="py-2.5 pl-2 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onInspectFile(f)}
                          className="inline-flex h-10 w-10 items-center justify-center rounded border border-[#26262e] bg-[#18181d] text-[#9393a2] hover:border-[#d71921] hover:text-white"
                          aria-label={`Inspect ${f.name}`}
                        >
                          <Info className="h-5 w-5" />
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
  );
}
