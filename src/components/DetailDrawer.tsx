import { useEffect, useState } from 'react';
import { Copy, ExternalLink, FolderOpen, Package, X } from 'lucide-react';
import { api } from '../api/client';
import type { FileEntry, PackageOwnerResult, TreeNode } from '../shared/types';
import { formatAge, formatBytes, formatTime, shellQuote, sparseRatio } from '../shared/treemap';

export type InspectableItem =
  | (TreeNode & { _source?: 'tree' })
  | (FileEntry & { is_dir?: false; dirs?: 0; files?: 1; mtime_max?: number; ctime_max?: number; atime_max?: number });

interface DetailDrawerProps {
  item: InspectableItem | null;
  baseUnit: 1024 | 1000;
  redactActive: boolean;
  allowOpen: boolean;
  onClose: () => void;
  onCopy: (text: string, msg?: string) => void;
  onDrillDir?: (path: string) => void;
  onOpenExternal?: (path: string) => void;
}

export function DetailDrawer({
  item,
  baseUnit,
  redactActive,
  allowOpen,
  onClose,
  onCopy,
  onDrillDir,
  onOpenExternal,
}: DetailDrawerProps) {
  const [pkgInfo, setPkgInfo] = useState<PackageOwnerResult | null>(null);
  const [pkgLoading, setPkgLoading] = useState(false);
  const [pkgError, setPkgError] = useState<string | null>(null);

  useEffect(() => {
    setPkgInfo(null);
    setPkgError(null);
    setPkgLoading(false);
  }, [item?.path]);

  useEffect(() => {
    if (!item) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [item, onClose]);

  if (!item) return null;

  const isDir = Boolean(item.is_dir);
  const alloc = item.alloc ?? 0;
  const app = item.app ?? 0;
  const sparse = sparseRatio(alloc, app);
  const sparseDiff = Math.max(0, app - alloc);
  const mtime = 'mtime_max' in item ? (item.mtime_max ?? ('mtime' in item ? item.mtime : 0)) : ('mtime' in item ? item.mtime : 0);
  const ctime = 'ctime_max' in item ? (item.ctime_max ?? ('ctime' in item ? item.ctime : 0)) : ('ctime' in item ? item.ctime : 0);
  const atime = 'atime_max' in item ? (item.atime_max ?? ('atime' in item ? item.atime : 0)) : ('atime' in item ? item.atime : 0);
  const symlinkTarget = 'symlink_target' in item ? item.symlink_target : undefined;
  const brokenSymlink = 'broken_symlink' in item ? item.broken_symlink : false;
  const quoted = shellQuote(item.path);

  const commands = isDir
    ? [
        { label: 'Inspect children sizes', cmd: `du -sh -- ${quoted}/* 2>/dev/null | sort -hr | head -n 20` },
        { label: 'Check directory inode count', cmd: `find ${quoted} -xdev | wc -l` },
        { label: 'Directory metadata', cmd: `stat -- ${quoted}` },
      ]
    : [
        { label: 'Full inode & timestamp metadata', cmd: `stat -- ${quoted}` },
        { label: 'Inspect file type header', cmd: `file -- ${quoted}` },
        ...(symlinkTarget !== undefined ? [{ label: 'Resolve symlink chain', cmd: `readlink -f -- ${quoted}` }] : []),
        { label: 'Check open processes', cmd: `lsof -- ${quoted}` },
      ];

  const handleCheckPackage = async () => {
    if (redactActive) {
      setPkgError('Disable Redaction mode to query local package databases for the real path.');
      return;
    }
    setPkgLoading(true);
    setPkgError(null);
    try {
      const res = await api.getPackageOwner(item.path, false);
      setPkgInfo(res);
    } catch (err) {
      setPkgError(err instanceof Error ? err.message : 'Package lookup failed');
    } finally {
      setPkgLoading(false);
    }
  };

  return (
    <div className="fixed inset-y-0 right-0 z-40 flex w-full max-w-[420px] flex-col border-l border-[#26262e] bg-[#101014]">
      <div className="flex items-start justify-between gap-3 border-b border-[#26262e] px-5 py-4">
        <div className="min-w-0">
          <div className="text-xs text-[#808090]">
            {isDir ? 'Directory' : item.kind === 'symlink' ? (brokenSymlink ? 'Broken symlink' : 'Symlink') : 'File'}
            {' · '}
            {item.hidden ? 'Hidden dot-entry' : 'Visible'}
          </div>
          <h3 className="mt-1 truncate text-sm font-semibold text-white" title={item.name}>
            {item.name}
          </h3>
          <p className="mt-1 break-all font-mono text-[11px] text-[#9393a2]">{item.path}</p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#26262e] bg-[#18181d] text-[#9393a2] hover:border-[#d71921] hover:text-white"
          aria-label="Close inspector drawer"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onCopy(item.path, 'Path copied')}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#26262e] bg-[#18181d] px-3 py-1.5 text-xs text-[#e8e8ee] hover:border-[#d71921]"
          >
            <Copy className="h-3.5 w-3.5" />
            <span>Copy path</span>
          </button>
          {isDir && onDrillDir && (
            <button
              type="button"
              onClick={() => onDrillDir(item.path)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#d71921] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#b8151c]"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              <span>Open in Map</span>
            </button>
          )}
          {isDir && allowOpen && onOpenExternal && !redactActive && (
            <button
              type="button"
              onClick={() => onOpenExternal(item.path)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#26262e] bg-[#18181d] px-3 py-1.5 text-xs text-[#e8e8ee] hover:border-[#d71921]"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>Open folder</span>
            </button>
          )}
        </div>

        <div>
          <h4 className="mb-2 text-xs font-semibold text-[#e8e8ee]">Storage anatomy</h4>
          <dl className="divide-y divide-[#1e1e25] border-y border-[#26262e] font-mono tabular-nums">
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Allocated blocks</dt>
              <dd className="font-medium text-white">{formatBytes(alloc, baseUnit)}</dd>
            </div>
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Apparent size</dt>
              <dd className="text-[#e8e8ee]">{formatBytes(app, baseUnit)}</dd>
            </div>
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Sparse delta</dt>
              <dd className={sparseDiff > 65536 ? 'text-[#d97706]' : 'text-[#a0a0b0]'}>
                {sparseDiff > 0 ? `${formatBytes(sparseDiff, baseUnit)} (${((sparse ?? 0) * 100).toFixed(1)}%)` : 'None'}
              </dd>
            </div>
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Contained files</dt>
              <dd className="text-[#e8e8ee]">{(item.files ?? 1).toLocaleString()}</dd>
            </div>
            {isDir && (
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-[#808090]">Subdirectories</dt>
                <dd className="text-[#e8e8ee]">{(item.dirs ?? 0).toLocaleString()}</dd>
              </div>
            )}
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Hardlinks (nlink)</dt>
              <dd className="text-[#e8e8ee]">{item.nlink ?? 1}</dd>
            </div>
          </dl>
        </div>

        <div>
          <h4 className="mb-2 text-xs font-semibold text-[#e8e8ee]">Ownership & permissions</h4>
          <dl className="divide-y divide-[#1e1e25] border-y border-[#26262e] font-mono tabular-nums">
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Owner / Group</dt>
              <dd className="text-[#e8e8ee]">
                {item.owner ?? item.uid ?? '—'}:{item.group ?? item.gid ?? '—'}
              </dd>
            </div>
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Mode</dt>
              <dd className="text-[#e8e8ee]">
                {item.mode ?? '—'} {item.mode_octal ? `(${item.mode_octal})` : ''}
              </dd>
            </div>
            {symlinkTarget !== undefined && (
              <div className="py-2">
                <dt className="text-[#808090]">Symlink target</dt>
                <dd className={`mt-1 break-all ${brokenSymlink ? 'text-[#d97706]' : 'text-[#e8e8ee]'}`}>
                  {symlinkTarget} {brokenSymlink ? '(target missing)' : ''}
                </dd>
              </div>
            )}
          </dl>
        </div>

        <div>
          <h4 className="mb-2 text-xs font-semibold text-[#e8e8ee]">Timestamps</h4>
          <dl className="divide-y divide-[#1e1e25] border-y border-[#26262e] font-mono tabular-nums">
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Modified (mtime)</dt>
              <dd className="text-right text-[#e8e8ee]">
                {formatTime(mtime)} <span className="text-[#70707f]">· {formatAge(mtime)}</span>
              </dd>
            </div>
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Changed (ctime)</dt>
              <dd className="text-right text-[#e8e8ee]">
                {formatTime(ctime)} <span className="text-[#70707f]">· {formatAge(ctime)}</span>
              </dd>
            </div>
            <div className="flex justify-between gap-4 py-2">
              <dt className="text-[#808090]">Accessed (atime)</dt>
              <dd className="text-right text-[#e8e8ee]">
                {formatTime(atime)} <span className="text-[#70707f]">· {formatAge(atime)}</span>
              </dd>
            </div>
          </dl>
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h4 className="text-xs font-semibold text-[#e8e8ee]">Package ownership hint</h4>
            <button
              type="button"
              onClick={handleCheckPackage}
              disabled={pkgLoading}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#26262e] bg-[#18181d] px-2.5 py-1 text-[11px] text-[#e8e8ee] hover:border-[#d71921] disabled:opacity-50"
            >
              <Package className="h-3 w-3" />
              <span>{pkgLoading ? 'Checking' : 'Check owner'}</span>
            </button>
          </div>
          {pkgError && <p className="text-[#d97706]">{pkgError}</p>}
          {pkgInfo && (
            <div className="rounded-md border border-[#26262e] bg-[#141418] p-2.5 font-mono text-[11px]">
              <div className={pkgInfo.managed ? 'text-[#22c55e]' : 'text-[#a0a0b0]'}>
                {pkgInfo.managed ? `Managed by ${pkgInfo.manager}: ${pkgInfo.package_name}` : 'Unmanaged path (user/runtime/local data)'}
              </div>
              <div className="mt-1 break-all text-[#70707f]">{pkgInfo.detail}</div>
            </div>
          )}
          {!pkgInfo && !pkgError && (
            <p className="text-[11px] text-[#70707f]">
              Queries dpkg, pacman, or rpm (read-only) to check whether this path came from a distro package.
            </p>
          )}
        </div>

        <div>
          <h4 className="mb-2 text-xs font-semibold text-[#e8e8ee]">Read-only terminal commands</h4>
          <div className="space-y-2">
            {commands.map((c) => (
              <div key={c.label} className="rounded-md border border-[#26262e] bg-[#0b0b0e] p-2.5">
                <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-[#808090]">
                  <span>{c.label}</span>
                  <button
                    type="button"
                    onClick={() => onCopy(c.cmd, 'Command copied')}
                    className="font-mono text-[10px] text-[#e8e8ee] hover:text-[#d71921]"
                  >
                    Copy
                  </button>
                </div>
                <code className="block overflow-x-auto font-mono text-[11px] text-[#c8c8d4] whitespace-nowrap">
                  {c.cmd}
                </code>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
