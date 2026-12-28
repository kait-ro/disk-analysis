import type { AgeBucket } from '../shared/types';
import { formatBytes } from '../shared/treemap';

interface AgeHistogramProps {
  buckets: AgeBucket[];
  baseUnit: 1024 | 1000;
  mode?: 'bytes' | 'files';
  onModeChange?: (mode: 'bytes' | 'files') => void;
}

export function AgeHistogram({ buckets, baseUnit, mode = 'bytes', onModeChange }: AgeHistogramProps) {
  const values = buckets.map((b) => (mode === 'bytes' ? b.alloc : b.files));
  const maxVal = Math.max(1, ...values);
  const totalVal = Math.max(1, values.reduce((a, b) => a + b, 0));

  return (
    <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-[22px] font-semibold text-white">Age distribution</h3>
          <p className="text-[20px] text-[#808090]">Grouped by max(mtime, ctime) across all scanned files</p>
        </div>
        {onModeChange && (
          <div className="flex items-center gap-1 rounded-md border border-[#26262e] bg-[#18181d] p-0.5">
            <button
              type="button"
              onClick={() => onModeChange('bytes')}
              className={`rounded px-3 py-1.5 text-[20px] transition-colors whitespace-nowrap ${
                mode === 'bytes' ? 'bg-[#282832] font-medium text-white' : 'text-[#808090] hover:text-white'
              }`}
            >
              Bytes
            </button>
            <button
              type="button"
              onClick={() => onModeChange('files')}
              className={`rounded px-3 py-1.5 text-[20px] transition-colors whitespace-nowrap ${
                mode === 'files' ? 'bg-[#282832] font-medium text-white' : 'text-[#808090] hover:text-white'
              }`}
            >
              Files
            </button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {buckets.map((bucket, idx) => {
          const val = values[idx];
          const heightPct = val > 0 ? Math.max(6, (val / maxVal) * 100) : 0;
          const sharePct = (val / totalVal) * 100;
          const isRecent = idx <= 1;
          return (
            <div key={bucket.label} className="flex flex-col">
              <div className="flex h-24 items-end rounded-sm bg-[#16161b] px-2 pt-2">
                <div
                  className={`w-full rounded-t-[2px] transition-opacity ${
                    val === 0 ? 'bg-transparent' : isRecent ? 'bg-[#d71921]' : 'bg-[#5a5a69]'
                  }`}
                  style={{ height: `${heightPct.toFixed(1)}%` }}
                />
              </div>
              <div className="mt-2 font-mono text-[20px] font-medium text-[#e8e8ee]">{bucket.label}</div>
              <div className="font-mono text-[20px] tabular-nums text-[#a0a0b0]">
                {mode === 'bytes' ? formatBytes(bucket.alloc, baseUnit) : `${bucket.files.toLocaleString()} files`}
              </div>
              <div className="font-mono text-[20px] tabular-nums text-[#6d6d7b]">
                {sharePct.toFixed(1)}%
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
