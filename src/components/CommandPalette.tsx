import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, Search } from 'lucide-react';
import type { MountInfo, SignalEntry, ViewId } from '../shared/types';
import { formatBytes } from '../shared/treemap';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  mounts: MountInfo[];
  signals: SignalEntry[];
  baseUnit: 1024 | 1000;
  onNavigate: (view: ViewId) => void;
  onScanPath: (path: string) => void;
  onToggleRedact: () => void;
  onToggleUnit: () => void;
  onOpenSaveSnapshot: () => void;
}

interface PaletteAction {
  id: string;
  group: string;
  label: string;
  meta: string;
  run: () => void;
}

export function CommandPalette({
  open,
  onClose,
  mounts,
  signals,
  baseUnit,
  onNavigate,
  onScanPath,
  onToggleRedact,
  onToggleUnit,
  onOpenSaveSnapshot,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setSelectedIdx(0);
      return;
    }
    requestAnimationFrame(() => inputRef.current?.focus());
  }, [open]);

  const actions = useMemo<PaletteAction[]>(() => {
    const list: PaletteAction[] = [
      { id: 'v-overview', group: 'Views', label: 'Overview & Mounts', meta: 'Key 1', run: () => onNavigate('overview') },
      { id: 'v-map', group: 'Views', label: 'Disk Map (Treemap & Icicle)', meta: 'Key 2', run: () => onNavigate('map') },
      { id: 'v-inspector', group: 'Views', label: 'File & Subtree Inspector', meta: 'Key 3', run: () => onNavigate('inspector') },
      { id: 'v-growth', group: 'Views', label: 'Recent Growth', meta: 'Key 4', run: () => onNavigate('growth') },
      { id: 'v-signals', group: 'Views', label: 'Storage Signals', meta: 'Key 5', run: () => onNavigate('signals') },
      { id: 'v-hygiene', group: 'Views', label: 'Duplicates & Hygiene', meta: 'Key 6', run: () => onNavigate('hygiene') },
      { id: 'v-snapshots', group: 'Views', label: 'Snapshots & Diff', meta: 'Key 7', run: () => onNavigate('snapshots') },
      { id: 'v-privacy', group: 'Views', label: 'Privacy & Config', meta: 'Key 8', run: () => onNavigate('privacy') },
      { id: 'a-snap', group: 'Actions', label: 'Save Snapshot', meta: 'Compare future changes', run: onOpenSaveSnapshot },
      { id: 'a-redact', group: 'Actions', label: 'Toggle Redaction Mode', meta: 'Mask usernames & sensitive paths', run: onToggleRedact },
      { id: 'a-unit', group: 'Actions', label: 'Toggle GiB / GB Units', meta: baseUnit === 1024 ? 'Switch to SI (1000)' : 'Switch to IEC (1024)', run: onToggleUnit },
    ];

    for (const m of mounts) {
      list.push({
        id: `m-${m.mount}`,
        group: 'Scan Mount',
        label: m.mount,
        meta: `${formatBytes(m.used, baseUnit)} / ${formatBytes(m.total, baseUnit)}`,
        run: () => onScanPath(m.mount),
      });
    }

    for (const s of signals.slice(0, 15)) {
      list.push({
        id: `s-${s.path}`,
        group: 'Discovered Signals',
        label: `${s.label} — ${s.path}`,
        meta: formatBytes(s.alloc, baseUnit),
        run: () => onScanPath(s.path),
      });
    }

    return list;
  }, [mounts, signals, baseUnit, onNavigate, onScanPath, onToggleRedact, onToggleUnit, onOpenSaveSnapshot]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions.slice(0, 16);
    const matches = actions.filter(
      (a) => a.label.toLowerCase().includes(q) || a.group.toLowerCase().includes(q) || a.meta.toLowerCase().includes(q)
    );
    if (query.trim().startsWith('/')) {
      matches.unshift({
        id: 'custom-path',
        group: 'Scan Path',
        label: query.trim(),
        meta: 'Run read-only scan',
        run: () => onScanPath(query.trim()),
      });
    }
    return matches.slice(0, 16);
  }, [actions, query, onScanPath]);

  useEffect(() => {
    setSelectedIdx(0);
  }, [query]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/75 px-4 pt-16"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-2xl overflow-hidden rounded-lg border border-[#26262e] bg-[#111114]">
        <div className="flex items-center gap-3 border-b border-[#26262e] px-4 py-3.5">
          <Search className="h-5 w-5 shrink-0 text-[#808090]" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                onClose();
              } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setSelectedIdx((i) => Math.min(filtered.length - 1, i + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setSelectedIdx((i) => Math.max(0, i - 1));
              } else if (e.key === 'Enter' && filtered[selectedIdx]) {
                e.preventDefault();
                filtered[selectedIdx].run();
                onClose();
              }
            }}
            placeholder="Jump to view, mount, path, or enter /path..."
            className="w-full bg-transparent text-[20px] text-white placeholder-[#6d6d7b] focus:outline-none"
          />
        </div>
        <div className="max-h-96 overflow-y-auto py-1">
          {filtered.length === 0 ? (
            <div className="px-4 py-8 text-center text-[20px] text-[#70707f]">No matching commands or paths.</div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                onMouseEnter={() => setSelectedIdx(idx)}
                onClick={() => {
                  item.run();
                  onClose();
                }}
                className={`flex w-full items-center justify-between gap-4 px-4 py-2.5 text-left text-[20px] transition-colors ${
                  idx === selectedIdx ? 'bg-[#d71921]/15 text-white' : 'text-[#c0c0ce] hover:bg-[#18181d]'
                }`}
              >
                <div className="min-w-0">
                  <div className="truncate font-medium">{item.label}</div>
                  <div className="text-[20px] text-[#70707f]">{item.group}</div>
                </div>
                <div className="flex shrink-0 items-center gap-2 font-mono text-[20px] text-[#808090]">
                  <span>{item.meta}</span>
                  <ArrowRight className="h-4 w-4" />
                </div>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
