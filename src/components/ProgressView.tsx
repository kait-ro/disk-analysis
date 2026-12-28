import type { ScanProgress } from '../shared/types';
import { formatBytes } from '../shared/treemap';

interface ProgressViewProps {
  progress: ScanProgress;
  baseUnit: 1024 | 1000;
  onCancel: () => void;
  onRetry: () => void;
}

export function ProgressView({ progress, baseUnit, onCancel, onRetry }: ProgressViewProps) {
  return (
    <div className="mx-auto mt-16 max-w-xl rounded-lg border border-[#26262e] bg-[#111114] p-7">
      <h2 className="text-base font-semibold text-white">
        {progress.error ? 'Scan could not complete' : progress.cancelled ? 'Scan cancelled' : 'Scanning filesystem'}
      </h2>
      <p className="mt-1 text-xs text-[#888898]">
        {progress.error
          ? progress.error
          : `Phase: ${progress.phase} · Read-only traversal (no files are modified).`}
      </p>

      <div className="mt-5 grid grid-cols-2 gap-3 border-y border-[#26262e] py-4 font-mono text-xs tabular-nums sm:grid-cols-4">
        <div>
          <div className="text-[11px] text-[#70707f]">Files</div>
          <div className="mt-0.5 font-semibold text-white">{progress.files_scanned.toLocaleString()}</div>
        </div>
        <div>
          <div className="text-[11px] text-[#70707f]">Dirs</div>
          <div className="mt-0.5 font-semibold text-white">{progress.dirs_scanned.toLocaleString()}</div>
        </div>
        <div>
          <div className="text-[11px] text-[#70707f]">Allocated</div>
          <div className="mt-0.5 font-semibold text-white">{formatBytes(progress.bytes_scanned, baseUnit)}</div>
        </div>
        <div>
          <div className="text-[11px] text-[#70707f]">Elapsed</div>
          <div className="mt-0.5 font-semibold text-white">{progress.elapsed_s.toFixed(1)}s</div>
        </div>
      </div>

      {progress.current_path && (
        <div className="mt-3 truncate font-mono text-[11px] text-[#7d7d8c]" title={progress.current_path}>
          {progress.current_path}
        </div>
      )}

      <div className="mt-5 flex items-center justify-end gap-2">
        {progress.running ? (
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md border border-[#26262e] bg-[#18181d] px-4 py-2 text-xs text-[#e8e8ee] transition-colors hover:border-[#d71921] hover:text-white"
          >
            Cancel scan
          </button>
        ) : (
          <button
            type="button"
            onClick={onRetry}
            className="rounded-md bg-[#d71921] px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#b8151c]"
          >
            Start scan
          </button>
        )}
      </div>
    </div>
  );
}
