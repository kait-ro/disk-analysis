import type { ScanPayload } from '../shared/types';
import { formatBytes } from '../shared/treemap';

interface SignalsViewProps {
  data: ScanPayload;
  baseUnit: 1024 | 1000;
  onScanPath: (path: string) => void;
  onCopy: (text: string, msg?: string) => void;
}

const CATEGORY_ORDER = [
  'System',
  'Package Managers',
  'Containers & VMs',
  'User XDG',
  'Dev Toolchains',
  'ML & Models',
  'Custom Local Config',
];

export function SignalsView({ data, baseUnit, onScanPath, onCopy }: SignalsViewProps) {
  const byCategory = new Map<string, typeof data.signals>();
  for (const s of data.signals) {
    const list = byCategory.get(s.category) ?? [];
    list.push(s);
    byCategory.set(s.category, list);
  }

  const orderedCategories = [
    ...CATEGORY_ORDER.filter((c) => byCategory.has(c)),
    ...Array.from(byCategory.keys()).filter((c) => !CATEGORY_ORDER.includes(c)),
  ];

  const denom = Math.max(1, data.root_mount?.used || data.bytes_scanned || 1);

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-white">Universal Linux storage signals</h2>
            <p className="text-xs text-[#808090]">
              Auto-discovered FHS, XDG, package manager, and runtime paths present on this host — plus any custom entries from your local config
            </p>
          </div>
          <div className="font-mono text-xs text-[#9393a2]">
            {data.host.distro} · {data.is_root_user ? 'root scope' : 'user scope'}
          </div>
        </div>

        {(data.host.package_managers.length > 0 || data.host.detected_runtimes.length > 0) && (
          <div className="mt-3 flex flex-wrap gap-x-6 gap-y-1 border-t border-[#26262e] pt-3 text-xs text-[#9393a2]">
            {data.host.package_managers.length > 0 && (
              <div>
                <span className="text-[#70707f]">Package managers: </span>
                <span className="font-mono text-[#e8e8ee]">{data.host.package_managers.join(' · ')}</span>
              </div>
            )}
            {data.host.detected_runtimes.length > 0 && (
              <div>
                <span className="text-[#70707f]">Detected runtimes: </span>
                <span className="font-mono text-[#e8e8ee]">{data.host.detected_runtimes.join(' · ')}</span>
              </div>
            )}
          </div>
        )}
      </div>

      {orderedCategories.length === 0 ? (
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-8 text-center text-xs text-[#70707f]">
          No standard FHS/XDG signal paths with readable data were found in this scope.
        </div>
      ) : (
        orderedCategories.map((cat) => {
          const items = byCategory.get(cat) ?? [];
          return (
            <section key={cat} className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
              <h3 className="mb-3 text-xs font-semibold text-[#c8c8d4]">{cat}</h3>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                {items.map((sig) => {
                  const pct = Math.min(100, (sig.alloc / denom) * 100);
                  const isLarge = sig.alloc >= 1024 * 1024 * 1024;
                  return (
                    <div
                      key={`${sig.category}-${sig.path}`}
                      className={`flex flex-col justify-between gap-2 rounded-md border p-3 ${
                        isLarge ? 'border-[#d71921]/50 bg-[#171214]' : 'border-[#26262e] bg-[#16161b]'
                      }`}
                    >
                      <div>
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="text-[13px] font-medium text-white">{sig.label}</span>
                          <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-white">
                            {formatBytes(sig.alloc, baseUnit)}
                          </span>
                        </div>
                        <div className="mt-1.5 h-1 w-full overflow-hidden rounded-sm bg-[#24242d]">
                          <div
                            className={`h-full ${isLarge ? 'bg-[#d71921]' : 'bg-[#636372]'}`}
                            style={{ width: `${pct.toFixed(1)}%` }}
                          />
                        </div>
                        <div className="mt-1.5 break-all font-mono text-[11px] text-[#808090]">{sig.path}</div>
                        <div className="mt-1 font-mono text-[10px] text-[#6d6d7b]">
                          {sig.files.toLocaleString()} files
                          {sig.recent_7d ? ` · ${formatBytes(sig.recent_7d, baseUnit)} in 7d` : ''}
                          {sig.unreadable > 0 ? ` · ${sig.unreadable} unreadable` : ''}
                          {sig.source === 'config' ? ' · custom config' : ''}
                        </div>
                      </div>

                      <div className="mt-1 flex items-center justify-between gap-2 rounded border border-[#26262e] bg-[#0b0b0e] px-2 py-1.5 font-mono text-[10px]">
                        <code className="truncate text-[#c0c0ce]" title={sig.cmd}>
                          {sig.cmd}
                        </code>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onCopy(sig.cmd, 'Command copied')}
                            className="text-[#a0a0b0] hover:text-white"
                          >
                            Copy
                          </button>
                          <button
                            type="button"
                            onClick={() => onScanPath(sig.path)}
                            className="text-[#d71921] hover:text-[#ff5c63]"
                          >
                            Scan
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          );
        })
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <h3 className="mb-3 text-sm font-semibold text-white">Build, cache & environment directories</h3>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-xs tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                  <th className="py-2 pr-3 font-medium">Path</th>
                  <th className="px-2 py-2 text-right font-medium">Allocated</th>
                  <th className="px-2 py-2 text-right font-medium">Files</th>
                  <th className="py-2 pl-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {data.artifacts.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-[#70707f]">
                      No tracked build/dependency folders found ≥ 1 MiB.
                    </td>
                  </tr>
                ) : (
                  data.artifacts.map((art) => (
                    <tr key={art.path} className="h-9 hover:bg-[#17171d]">
                      <td className="max-w-[340px] truncate py-1.5 pr-3" title={art.path}>
                        <span className="mr-2 text-[#d71921]">{art.name}</span>
                        <span className="text-[#c0c0ce]">{art.path}</span>
                      </td>
                      <td className="px-2 py-1.5 text-right text-white whitespace-nowrap">
                        {formatBytes(art.alloc, baseUnit)}
                      </td>
                      <td className="px-2 py-1.5 text-right text-[#808090] whitespace-nowrap">
                        {art.files.toLocaleString()}
                      </td>
                      <td className="py-1.5 pl-2 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onCopy(art.path, 'Path copied')}
                          className="rounded border border-[#26262e] bg-[#18181d] px-2 py-0.5 text-[10px] text-[#c8c8d4] hover:border-[#d71921]"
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

        <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
          <h3 className="mb-3 text-sm font-semibold text-white">Deleted files still held open (lsof +L1)</h3>
          <div className="overflow-x-auto">
            <table className="w-full font-mono text-xs tabular-nums">
              <thead>
                <tr className="border-b border-[#26262e] text-left text-[11px] text-[#808090]">
                  <th className="py-2 pr-3 font-medium">Process</th>
                  <th className="px-2 py-2 text-right font-medium">Size</th>
                  <th className="py-2 pl-2 font-medium">Path</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c23]">
                {data.deleted_open.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-8 text-center text-[#70707f]">
                      No large unlinked-open files detected ({data.is_root_user ? 'system' : 'current user'} scope).
                    </td>
                  </tr>
                ) : (
                  data.deleted_open.map((d, idx) => (
                    <tr key={`${d.pid}-${d.name}-${idx}`} className="h-9 hover:bg-[#17171d]">
                      <td className="py-1.5 pr-3 text-[#e8e8ee] whitespace-nowrap">
                        {d.cmd} ({d.pid})
                      </td>
                      <td className="px-2 py-1.5 text-right text-[#ff6b71] whitespace-nowrap">
                        {formatBytes(d.size, baseUnit)}
                      </td>
                      <td className="max-w-[260px] truncate py-1.5 pl-2 text-[#9393a2]" title={d.name}>
                        {d.name}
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
  );
}
