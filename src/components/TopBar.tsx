import { Menu, RefreshCw, Search } from 'lucide-react';

interface TopBarProps {
  currentPath: string;
  viewLabel: string;
  scanning: boolean;
  onOpenMenu: () => void;
  onOpenCommandPalette: () => void;
  onRescan: () => void;
}

/**
 * Clean 3-zone single-row header:
 * Zone 1: View & path breadcrumb  |  Zone 2: Quick jump search trigger  |  Zone 3: 1 primary Scan action
 */
export function TopBar({
  currentPath,
  viewLabel,
  scanning,
  onOpenMenu,
  onOpenCommandPalette,
  onRescan,
}: TopBarProps) {
  return (
    <header className="flex min-h-[68px] shrink-0 items-center justify-between gap-4 border-b border-[#26262e] bg-[#0b0b0e] px-4 py-2.5 lg:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMenu}
          className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-md border border-[#26262e] bg-[#141418] text-[#9393a2] hover:text-white lg:hidden"
          aria-label="Open navigation"
        >
          <Menu className="h-5 w-5" />
        </button>
        <div className="flex min-w-0 items-center gap-2 text-[20px]">
          <span className="font-semibold text-white whitespace-nowrap shrink-0">{viewLabel}</span>
          <span aria-hidden="true" className="text-[#4a4a57]">/</span>
          <span className="truncate font-mono text-[20px] text-[#9393a2]" title={currentPath}>
            {currentPath || 'Initializing'}
          </span>
        </div>
      </div>

      <button
        type="button"
        onClick={onOpenCommandPalette}
        className="hidden h-11 min-w-[240px] items-center justify-between gap-4 rounded-md border border-[#26262e] bg-[#141418] px-3.5 text-[20px] text-[#848494] transition-colors hover:border-[#3c3c48] hover:text-[#e8e8ee] md:flex whitespace-nowrap shrink-0"
      >
        <span className="flex items-center gap-2">
          <Search className="h-4 w-4 shrink-0" />
          <span>Jump</span>
        </span>
        <span className="font-mono text-[20px] text-[#60606e]">Ctrl+K</span>
      </button>

      <div className="flex shrink-0 items-center">
        <button
          type="button"
          onClick={onRescan}
          disabled={scanning}
          className="inline-flex h-11 items-center gap-2 rounded-md bg-[#d71921] px-4 text-[20px] font-semibold text-white transition-colors hover:bg-[#b8151c] disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`h-4 w-4 shrink-0 ${scanning ? 'animate-spin' : ''}`} />
          <span>{scanning ? 'Scanning' : 'Rescan'}</span>
        </button>
      </div>
    </header>
  );
}
