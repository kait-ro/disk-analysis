import {
  Activity,
  Camera,
  Clock,
  FolderSearch,
  HardDrive,
  LayoutGrid,
  Menu,
  Shield,
  Wrench,
} from 'lucide-react';
import type { MountInfo, ViewId } from '../shared/types';
import { formatBytes } from '../shared/treemap';

interface SidebarProps {
  activeView: ViewId;
  onSelectView: (view: ViewId) => void;
  mounts: MountInfo[];
  currentRoot: string;
  onSelectMount: (mountPath: string) => void;
  baseUnit: 1024 | 1000;
  redactActive: boolean;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{ id: ViewId; label: string; key: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', key: '1', icon: LayoutGrid },
  { id: 'map', label: 'Disk Map', key: '2', icon: HardDrive },
  { id: 'inspector', label: 'Inspector', key: '3', icon: FolderSearch },
  { id: 'growth', label: 'Recent Growth', key: '4', icon: Clock },
  { id: 'signals', label: 'Storage Signals', key: '5', icon: Activity },
  { id: 'hygiene', label: 'Duplicates & Hygiene', key: '6', icon: Wrench },
  { id: 'snapshots', label: 'Snapshots & Diff', key: '7', icon: Camera },
  { id: 'privacy', label: 'Privacy & Config', key: '8', icon: Shield },
];

export function Sidebar({
  activeView,
  onSelectView,
  mounts,
  currentRoot,
  onSelectMount,
  baseUnit,
  redactActive,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const content = (
    <div className="flex h-full flex-col justify-between bg-[#0e0e11] px-3 py-4">
      <div className="space-y-6">
        <div className="flex items-center justify-between px-2">
          <span className="font-mono text-sm font-bold tracking-wider text-white whitespace-nowrap">
            Disk X-Ray
          </span>
          <button
            type="button"
            onClick={onCloseMobile}
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-[#26262e] text-[#9393a2] lg:hidden"
            aria-label="Close navigation"
          >
            <Menu className="h-4 w-4" />
          </button>
        </div>

        <nav className="space-y-0.5" aria-label="Primary views">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectView(item.id);
                  onCloseMobile();
                }}
                className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-[13px] transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#d71921]/14 font-medium text-white'
                    : 'text-[#9393a2] hover:bg-[#18181d] hover:text-[#e8e8ee]'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-[#d71921]' : 'text-[#70707f]'}`} />
                  <span>{item.label}</span>
                </span>
                <span className="font-mono text-[10px] text-[#60606e]">{item.key}</span>
              </button>
            );
          })}
        </nav>

        {mounts.length > 0 && (
          <div className="border-t border-[#26262e] pt-4">
            <div className="mb-2 px-2 text-xs font-medium text-[#70707f]">Mounted filesystems</div>
            <div className="space-y-1">
              {mounts.slice(0, 6).map((m) => {
                const pct = m.total > 0 ? Math.min(100, (m.used / m.total) * 100) : 0;
                const active = currentRoot === m.mount;
                return (
                  <button
                    key={m.mount}
                    type="button"
                    onClick={() => {
                      onSelectMount(m.mount);
                      onCloseMobile();
                    }}
                    className={`block w-full rounded-md px-2.5 py-2 text-left transition-colors ${
                      active ? 'bg-[#18181d] text-white' : 'text-[#9393a2] hover:bg-[#15151a] hover:text-[#e8e8ee]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-xs">
                      <span className="truncate">{m.mount}</span>
                      <span className="shrink-0 tabular-nums text-[11px] text-[#7c7c8c]">{pct.toFixed(0)}%</span>
                    </div>
                    <div className="mt-1.5 h-1 w-full overflow-hidden rounded-sm bg-[#22222a]">
                      <div
                        className={`h-full ${pct >= 88 ? 'bg-[#d71921]' : 'bg-[#6e6e7d]'}`}
                        style={{ width: `${pct.toFixed(1)}%` }}
                      />
                    </div>
                    <div className="mt-1 font-mono text-[10px] tabular-nums text-[#6d6d7b]">
                      {formatBytes(m.used, baseUnit)} / {formatBytes(m.total, baseUnit)}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>

      <div className="border-t border-[#26262e] px-2 pt-3 text-[11px] text-[#6d6d7b]">
        <div className="flex items-center justify-between">
          <span>Read-only engine</span>
          <span>{redactActive ? 'Redacted' : 'Full view'}</span>
        </div>
        <div className="mt-1 font-mono text-[10px] text-[#585866]">
          Keys: 1–8 · Ctrl+K · u · r
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden w-[240px] shrink-0 border-r border-[#26262e] lg:block">
        {content}
      </aside>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          onClick={(e) => {
            if (e.target === e.currentTarget) onCloseMobile();
          }}
        >
          <div className="fixed inset-0 bg-black/70" onClick={onCloseMobile} />
          <aside className="relative z-50 h-full w-[256px] border-r border-[#26262e]">
            {content}
          </aside>
        </div>
      )}
    </>
  );
}
