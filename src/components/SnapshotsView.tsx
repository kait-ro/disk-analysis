import { useEffect, useState } from 'react';
import { Trash2 } from 'lucide-react';
import { api } from '../api/client';
import type { DiffResult, SnapshotSummary } from '../shared/types';
import { formatBytes, formatTime } from '../shared/treemap';

interface SnapshotsViewProps {
  baseUnit: 1024 | 1000;
  redactActive: boolean;
  refreshSignal: number;
  onOpenSaveModal: () => void;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export function SnapshotsView({
  baseUnit,
  redactActive,
  refreshSignal,
  onOpenSaveModal,
  onToast,
  onError,
}: SnapshotsViewProps) {
  const [snapshots, setSnapshots] = useState<SnapshotSummary[]>([]);
  const [snapA, setSnapA] = useState('');
  const [snapB, setSnapB] = useState('__current__');
  const [diff, setDiff] = useState<DiffResult | null>(null);
  const [loading, setLoading] = useState(false);

  const loadList = async () => {
    try {
      const list = await api.listSnapshots(redactActive);
      setSnapshots(list);
      if (list.length > 0 && !snapA) {
        setSnapA(list[0].id);
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Unable to load snapshots');
    }
  };

  useEffect(() => {
    void loadList();
  }, [redactActive, refreshSignal]);

  const runCompare = async () => {
    if (!snapA || !snapB) return;
    setLoading(true);
    try {
      const res = await api.diffSnapshots(snapA, snapB, redactActive);
      setDiff(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Diff failed');
    } finally {
      setLoading(false);
    }
  };

  const removeSnapshot = async (id: string) => {
    try {
      await api.deleteSnapshot(id);
      onToast('Snapshot metadata removed');
      const list = await api.listSnapshots(redactActive);
      setSnapshots(list);
      if (snapA === id) setSnapA(list[0]?.id ?? '');
      if (snapB === id) setSnapB('__current__');
      setDiff(null);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Snapshots & byte delta comparison</h2>
            <p className="text-xs text-[#808090]">
              Save immutable metadata snapshots over time to pinpoint exact directory growth or reclaimed space
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenSaveModal}
            className="h-8 rounded-md bg-[#d71921] px-3.5 text-xs font-semibold text-white hover:bg-[#b8151c] whitespace-nowrap"
          >
            Save snapshot
          </button>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#26262e] pt-3">
          <select
            value={snapA}
            onChange={(e) => setSnapA(e.target.value)}
            className="h-8 min-w-[220px] flex-1 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 font-mono text-xs text-[#e8e8ee]"
            aria-label="Baseline snapshot"
          >
            {snapshots.length === 0 ? (
              <option value="">No saved snapshots yet</option>
            ) : (
              snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label} ({formatTime(s.generated_at)} · {formatBytes(s.used ?? s.bytes_scanned, baseUnit)})
                </option>
              ))
            )}
          </select>
          <span className="font-mono text-xs text-[#70707f]">→</span>
          <select
            value={snapB}
            onChange={(e) => setSnapB(e.target.value)}
            className="h-8 min-w-[220px] flex-1 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 font-mono text-xs text-[#e8e8ee]"
            aria-label="Comparison target"
          >
            <option value="__current__">Current live scan</option>
            {snapshots.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label} ({formatTime(s.generated_at)} · {formatBytes(s.used ?? s.bytes_scanned, baseUnit)})
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={runCompare}
            disabled={!snapA || loading}
            className="h-8 rounded-md border border-[#d71921] bg-[#d71921]/14 px-4 text-xs font-medium text-white hover:bg-[#d71921]/25 disabled:opacity-40 whitespace-nowrap"
          >
            {loading ? 'Comparing...' : 'Compare'}
          </button>
        </div>

        {diff && (
          <div className="mt-4 space-y-4 border-t border-[#26262e] pt-4">
            <div className="flex flex-wrap gap-x-6 gap-y-1 font-mono text-xs tabular-nums text-[#a0a0b0]">
              <span>
                Scanned delta:{' '}
                <strong className={diff.scanned_delta > 0 ? 'text-[#ff6b71]' : diff.scanned_delta < 0 ? 'text-[#22c55e]' : 'text-white'}>
                  {formatBytes(diff.scanned_delta, baseUnit, true)}
                </strong>
              </span>
              {diff.used_delta !== null && (
                <span>
                  Mount used delta:{' '}
                  <strong className={diff.used_delta > 0 ? 'text-[#ff6b71]' : diff.used_delta < 0 ? 'text-[#22c55e]' : 'text-white'}>
                    {formatBytes(diff.used_delta, baseUnit, true)}
                  </strong>
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <div>
                <h3 className="mb-2 text-xs font-semibold text-[#c8c8d4]">Directory deltas</h3>
                <div className="overflow-x-auto">
                  <table className="w-full font-mono text-xs tabular-nums">
                    <thead>
                      <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                        <th className="py-2 pr-2 font-medium">Path</th>
                        <th className="px-2 py-2 text-right font-medium">Before</th>
                        <th className="px-2 py-2 text-right font-medium">After</th>
                        <th className="py-2 pl-2 text-right font-medium">Delta</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1c1c23]">
                      {diff.dirs.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="py-6 text-center text-[#70707f]">No directory size changes.</td>
                        </tr>
                      ) : (
                        diff.dirs.map((r) => (
                          <tr key={r.path} className="h-9">
                            <td className="max-w-[260px] truncate py-1.5 pr-2 text-[#e8e8ee]" title={r.path}>{r.path}</td>
                            <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">{formatBytes(r.a, baseUnit)}</td>
                            <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">{formatBytes(r.b, baseUnit)}</td>
                            <td className={`py-1.5 pl-2 text-right font-medium whitespace-nowrap ${r.delta > 0 ? 'text-[#ff6b71]' : 'text-[#22c55e]'}`}>
                              {formatBytes(r.delta, baseUnit, true)}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div>
                <h3 className="mb-2 text-xs font-semibold text-[#c8c8d4]">Signal deltas</h3>
                <div className="overflow-x-auto">
                  <table className="w-full font-mono text-xs tabular-nums">
                    <thead>
                      <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                        <th className="py-2 pr-2 font-medium">Signal</th>
                        <th className="px-2 py-2 text-right font-medium">Before</th>
                        <th className="px-2 py-2 text-right font-medium">After</th>
                        <th className="py-2 pl-2 text-right font-medium">Delta</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1c1c23]">
                      {diff.signals.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="py-6 text-center text-[#70707f]">No signal changes.</td>
                        </tr>
                      ) : (
                        diff.signals.map((r) => (
                          <tr key={r.path} className="h-9">
                            <td className="max-w-[240px] truncate py-1.5 pr-2 text-[#e8e8ee]" title={r.path}>
                              {r.label ?? r.path}
                            </td>
                            <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">{formatBytes(r.a, baseUnit)}</td>
                            <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">{formatBytes(r.b, baseUnit)}</td>
                            <td className={`py-1.5 pl-2 text-right font-medium whitespace-nowrap ${r.delta > 0 ? 'text-[#ff6b71]' : r.delta < 0 ? 'text-[#22c55e]' : 'text-[#808090]'}`}>
                              {formatBytes(r.delta, baseUnit, true)}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <h3 className="mb-3 text-sm font-semibold text-white">Saved snapshot store</h3>
        {snapshots.length === 0 ? (
          <div className="py-6 text-center text-xs text-[#70707f]">
            No snapshots saved yet. Click Save snapshot to record your baseline.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-xs tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                  <th className="py-2 pr-3 font-medium">Label</th>
                  <th className="px-2 py-2 font-medium">Root path</th>
                  <th className="px-2 py-2 text-right font-medium">Scanned</th>
                  <th className="px-2 py-2 text-right font-medium">Saved at</th>
                  <th className="py-2 pl-2 text-right font-medium">Remove</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {snapshots.map((s) => (
                  <tr key={s.id} className="h-9 hover:bg-[#17171d]">
                    <td className="py-1.5 pr-3 text-white">{s.label}</td>
                    <td className="max-w-[300px] truncate px-2 py-1.5 text-[#9393a2]" title={s.root_path}>
                      {s.root_path}
                    </td>
                    <td className="px-2 py-1.5 text-right text-[#e8e8ee] whitespace-nowrap">
                      {formatBytes(s.bytes_scanned, baseUnit)}
                    </td>
                    <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">
                      {formatTime(s.generated_at)}
                    </td>
                    <td className="py-1.5 pl-2 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => removeSnapshot(s.id)}
                        className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#26262e] bg-[#18181d] text-[#9393a2] hover:border-[#d71921] hover:text-white"
                        aria-label={`Delete snapshot ${s.label}`}
                        title="Deletes snapshot metadata only (never touches scanned files)"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
