import type { ScanPayload } from '../shared/types';
import { formatBytes } from '../shared/treemap';

interface CapacityStripProps {
  data: ScanPayload;
  baseUnit: 1024 | 1000;
  onShowUnreadable: () => void;
}

export function CapacityStrip({ data, baseUnit, onShowUnreadable }: CapacityStripProps) {
  const rm = data.root_mount;
  const usedPct = rm && rm.total > 0 ? Math.min(100, (rm.used / rm.total) * 100) : 0;
  const rsvPct = rm && rm.total > 0 ? Math.min(100 - usedPct, (rm.reserved / rm.total) * 100) : 0;

  return (
    <section className="rounded-lg border border-[#26262e] bg-[#111114] px-4 py-3.5">
      <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2 text-[20px]">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 font-mono tabular-nums">
          {rm ? (
            <>
              <span>
                <span className="text-[#808090]">Mount </span>
                <span className="font-semibold text-white">{rm.mount}</span>
                <span className="text-[#5c5c6a]"> ({rm.fstype})</span>
              </span>
              <span aria-hidden="true" className="text-[#3a3a45]">·</span>
              <span>
                <span className="text-[#808090]">Used </span>
                <span className="font-semibold text-white">{formatBytes(rm.used, baseUnit)}</span>
                <span className="text-[#808090]"> ({usedPct.toFixed(1)}%)</span>
              </span>
              <span aria-hidden="true" className="text-[#3a3a45]">·</span>
              <span>
                <span className="text-[#808090]">Avail </span>
                <span className="text-[#e8e8ee]">{formatBytes(rm.avail, baseUnit)}</span>
              </span>
              {rm.reserved > 0 && (
                <>
                  <span aria-hidden="true" className="text-[#3a3a45]">·</span>
                  <span>
                    <span className="text-[#808090]">Reserved </span>
                    <span className="text-[#e8e8ee]">{formatBytes(rm.reserved, baseUnit)}</span>
                  </span>
                </>
              )}
              {rm.inodes_total && rm.inodes_used !== undefined && (
                <>
                  <span aria-hidden="true" className="text-[#3a3a45]">·</span>
                  <span>
                    <span className="text-[#808090]">Inodes </span>
                    <span className="text-[#e8e8ee]">
                      {rm.inodes_used.toLocaleString()} / {rm.inodes_total.toLocaleString()}
                    </span>
                  </span>
                </>
              )}
            </>
          ) : (
            <span className="text-[#808090]">Mount stats unavailable</span>
          )}
        </div>

        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 font-mono tabular-nums">
          <span>
            <span className="text-[#808090]">Scanned </span>
            <span className="font-semibold text-white">{formatBytes(data.bytes_scanned, baseUnit)}</span>
          </span>
          <span aria-hidden="true" className="text-[#3a3a45]">·</span>
          <span>
            <span className="text-[#808090]">Files </span>
            <span className="text-[#e8e8ee]">{data.files_scanned.toLocaleString()}</span>
          </span>
          {data.hardlinks_saved > 0 && (
            <>
              <span aria-hidden="true" className="text-[#3a3a45]">·</span>
              <span>
                <span className="text-[#808090]">Hardlink-shared </span>
                <span className="text-[#e8e8ee]">{formatBytes(data.hardlinks_saved, baseUnit)}</span>
              </span>
            </>
          )}
          {data.sparse_files_count > 0 && (
            <>
              <span aria-hidden="true" className="text-[#3a3a45]">·</span>
              <span>
                <span className="text-[#808090]">Sparse </span>
                <span className="text-[#d97706]">{data.sparse_files_count}</span>
              </span>
            </>
          )}
          {data.unreadable_count > 0 && (
            <>
              <span aria-hidden="true" className="text-[#3a3a45]">·</span>
              <button
                type="button"
                onClick={onShowUnreadable}
                className="text-[#d97706] underline decoration-dotted underline-offset-2 hover:text-[#f59e0b]"
              >
                {data.unreadable_count} unreadable
              </button>
            </>
          )}
        </div>
      </div>

      <div className="flex h-2.5 w-full overflow-hidden rounded-sm bg-[#1b1b22]">
        <div
          className="h-full bg-[#d71921] transition-opacity duration-200"
          style={{ width: `${usedPct.toFixed(2)}%` }}
        />
        {rsvPct > 0 && (
          <div
            className="h-full bg-[#595968]"
            style={{ width: `${rsvPct.toFixed(2)}%` }}
          />
        )}
      </div>
    </section>
  );
}
