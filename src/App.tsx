/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { Camera, Shield } from 'lucide-react';
import { api, setAuthToken } from './api/client';
import type { FileEntry, ScanPayload, ScanProgress, TreeNode, ViewId } from './shared/types';
import { CapacityStrip } from './components/CapacityStrip';
import { CommandPalette } from './components/CommandPalette';
import { DetailDrawer, type InspectableItem } from './components/DetailDrawer';
import { ErrorBoundary } from './components/ErrorBoundary';
import { HygieneView } from './components/HygieneView';
import { InspectorView } from './components/InspectorView';
import { Modal } from './components/Modal';
import { OverviewView } from './components/OverviewView';
import { PrivacyView } from './components/PrivacyView';
import { ProgressView } from './components/ProgressView';
import { RecentGrowthView } from './components/RecentGrowthView';
import { Sidebar } from './components/Sidebar';
import { SignalsView } from './components/SignalsView';
import { SnapshotsView } from './components/SnapshotsView';
import { Toast } from './components/Toast';
import { TopBar } from './components/TopBar';
import { TreemapView } from './components/TreemapView';

const VIEW_LABELS: Record<ViewId, string> = {
  overview: 'Overview',
  map: 'Disk Map',
  inspector: 'Inspector',
  growth: 'Recent Growth',
  signals: 'Storage Signals',
  hygiene: 'Duplicates',
  snapshots: 'Snapshots',
  privacy: 'Privacy & Config',
};

const VIEW_KEYS: ViewId[] = [
  'overview',
  'map',
  'inspector',
  'growth',
  'signals',
  'hygiene',
  'snapshots',
  'privacy',
];

function findNodePathChain(root: TreeNode, targetPath: string): TreeNode[] | null {
  if (root.path === targetPath) return [root];
  for (const child of root.children || []) {
    if (child.is_dir && (targetPath === child.path || targetPath.startsWith(`${child.path.replace(/\/+$/, '')}/`))) {
      const sub = findNodePathChain(child, targetPath);
      if (sub) return [root, ...sub];
    }
  }
  return null;
}

export default function App() {
  const [activeView, setActiveView] = useState<ViewId>('overview');
  const [baseUnit, setBaseUnit] = useState<1024 | 1000>(1024);
  const [redactActive, setRedactActive] = useState(false);
  const [allowOpen, setAllowOpen] = useState(false);

  const [progress, setProgress] = useState<ScanProgress>({
    running: true,
    done: false,
    cancelled: false,
    phase: 'connecting',
    root_path: '',
    files_scanned: 0,
    dirs_scanned: 0,
    bytes_scanned: 0,
    current_path: '',
    elapsed_s: 0,
    error: null,
    scan_id: 0,
  });

  const [data, setData] = useState<ScanPayload | null>(null);
  const [rawRootPath, setRawRootPath] = useState('');
  const [nodeStack, setNodeStack] = useState<TreeNode[]>([]);
  const [targetInput, setTargetInput] = useState('');
  const [crossFs, setCrossFs] = useState(false);

  const [inspectedItem, setInspectedItem] = useState<InspectableItem | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [unreadableOpen, setUnreadableOpen] = useState(false);
  const [saveModalOpen, setSaveModalOpen] = useState(false);
  const [snapshotLabel, setSnapshotLabel] = useState('');
  const [snapshotRefresh, setSnapshotRefresh] = useState(0);
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  const [authRequired, setAuthRequired] = useState(false);
  const [tokenInput, setTokenInput] = useState('');

  const toastTimer = useRef<number | null>(null);
  const lastLoadedScanId = useRef<number>(-1);
  const isRunningRef = useRef<boolean>(true);
  const redactRef = useRef<boolean>(false);

  useEffect(() => {
    isRunningRef.current = progress.running;
  }, [progress.running]);

  useEffect(() => {
    redactRef.current = redactActive;
  }, [redactActive]);

  const showToast = useCallback((message: string) => {
    setToastMsg(message);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastMsg(null), 2400);
  }, []);

  const copyText = useCallback(
    (text: string, message = 'Copied') => {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard
          .writeText(text)
          .then(() => showToast(message))
          .catch(() => showToast('Clipboard unavailable'));
      } else {
        showToast('Clipboard unavailable');
      }
    },
    [showToast]
  );

  const loadScanData = useCallback(
    async (redactFlag: boolean, preservePath?: string) => {
      try {
        const payload = await api.getData(redactFlag);
        setData(payload);
        setCrossFs(payload.cross_fs);
        setAuthRequired(false);
        if (!redactFlag) {
          setRawRootPath(payload.root_path);
          setTargetInput(payload.root_path);
        }
        if (preservePath) {
          const chain = findNodePathChain(payload.tree, preservePath);
          setNodeStack(chain ?? [payload.tree]);
        } else {
          setNodeStack([payload.tree]);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to load scan data';
        if (msg.toLowerCase().includes('unauthorized')) {
          setAuthRequired(true);
        } else {
          showToast(msg);
        }
      }
    },
    [showToast]
  );

  // Load runtime defaults once
  useEffect(() => {
    api
      .getConfig(false)
      .then((cfg) => {
        setAllowOpen(cfg.allow_open);
        setCrossFs(cfg.cross_fs);
        if (cfg.default_path) {
          setRawRootPath(cfg.default_path);
          setTargetInput(cfg.default_path);
        }
        if (cfg.redact_default) setRedactActive(true);
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : '';
        if (msg.toLowerCase().includes('unauthorized')) setAuthRequired(true);
      });
  }, []);

  // Single steady polling loop (never tears down on every progress update)
  useEffect(() => {
    let cancelled = false;
    let timer: number | null = null;

    const tick = async () => {
      try {
        const st = await api.getStatus(redactRef.current);
        if (cancelled) return;
        setProgress(st);
        setAuthRequired(false);
        if (!redactRef.current && st.root_path) {
          setRawRootPath((prev) => prev || st.root_path);
        }
        if (st.done && st.scan_id !== lastLoadedScanId.current) {
          lastLoadedScanId.current = st.scan_id;
          await loadScanData(redactRef.current);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : '';
        if (msg.toLowerCase().includes('unauthorized')) {
          setAuthRequired(true);
          return;
        }
      }
      if (!cancelled) {
        timer = window.setTimeout(tick, isRunningRef.current ? 320 : 2000);
      }
    };

    void tick();
    return () => {
      cancelled = true;
      if (timer) window.clearTimeout(timer);
    };
  }, [loadScanData]);

  // Reload masked/unmasked payload cleanly whenever redaction mode changes
  useEffect(() => {
    if (lastLoadedScanId.current > 0) {
      void loadScanData(redactActive);
      setInspectedItem(null);
    }
  }, [redactActive, loadScanData]);

  const startScan = useCallback(
    async (rawPath: string, includeCrossFs = crossFs) => {
      const pathToScan = rawPath.trim() || rawRootPath || data?.root_path || '/';
      try {
        setInspectedItem(null);
        await api.rescan({ path: pathToScan, cross_fs: includeCrossFs });
        lastLoadedScanId.current = -1;
        setRawRootPath(pathToScan);
        setTargetInput(pathToScan);
        setProgress((prev) => ({
          ...prev,
          running: true,
          done: false,
          cancelled: false,
          phase: 'starting scan',
          root_path: pathToScan,
          error: null,
        }));
      } catch (err) {
        showToast(err instanceof Error ? err.message : 'Scan failed to start');
      }
    },
    [crossFs, rawRootPath, data?.root_path, showToast]
  );

  const handleCancelScan = useCallback(async () => {
    try {
      await api.cancelScan();
      setProgress((prev) => ({ ...prev, running: false, cancelled: true, phase: 'cancelled' }));
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Cancel failed');
    }
  }, [showToast]);

  const drillIntoNode = useCallback(
    async (node: TreeNode) => {
      if (!node.is_dir || !data) return;
      if (redactActive) {
        const chain = findNodePathChain(data.tree, node.path);
        if (chain) {
          setNodeStack(chain);
          setActiveView('map');
          return;
        }
        showToast('Disable Redaction mode to live-drill past cached depth');
        return;
      }
      const chain = findNodePathChain(data.tree, node.path);
      if (chain && (node.children?.length ?? 0) > 0 && !node.live) {
        setNodeStack(chain);
        setActiveView('map');
        return;
      }
      try {
        showToast('Loading directory...');
        const live = await api.listDir(node.path, false, 600);
        setNodeStack((prev) => {
          const existsIdx = prev.findIndex((n) => n.path === live.path);
          if (existsIdx >= 0) return [...prev.slice(0, existsIdx), live];
          return [...prev, live];
        });
        setActiveView('map');
      } catch (err) {
        showToast(err instanceof Error ? err.message : 'Unable to list folder');
      }
    },
    [data, redactActive, showToast]
  );

  const drillByPath = useCallback(
    async (targetPath: string) => {
      if (!data) return;
      const chain = findNodePathChain(data.tree, targetPath);
      if (chain) {
        setNodeStack(chain);
        setActiveView('map');
        return;
      }
      await drillIntoNode({
        ...data.tree,
        name: targetPath.split('/').pop() || targetPath,
        path: targetPath,
        is_dir: true,
        children: [],
      });
    },
    [data, drillIntoNode]
  );

  const expandBucket = useCallback(
    async (dirPath: string) => {
      if (redactActive) {
        showToast('Disable Redaction mode to expand truncated entries live');
        return;
      }
      try {
        showToast('Expanding all entries...');
        const expanded = await api.expandBucket(dirPath, false);
        setNodeStack((prev) =>
          prev.map((n, idx) => (idx === prev.length - 1 ? expanded : n))
        );
      } catch (err) {
        showToast(err instanceof Error ? err.message : 'Expand failed');
      }
    },
    [redactActive, showToast]
  );

  const handleOpenExternal = useCallback(
    async (dirPath: string) => {
      try {
        await api.openPath(dirPath);
        showToast('Opened folder in file manager');
      } catch (err) {
        showToast(err instanceof Error ? err.message : 'Unable to open folder');
      }
    },
    [showToast]
  );

  const handleSaveSnapshot = async () => {
    try {
      const res = await api.saveSnapshot(snapshotLabel);
      setSaveModalOpen(false);
      setSnapshotLabel('');
      setSnapshotRefresh((v) => v + 1);
      showToast(`Saved snapshot: ${res.label}`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to save snapshot');
    }
  };

  // Global keyboard shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (document.activeElement?.tagName ?? '').toLowerCase();
      const typing = tag === 'input' || tag === 'textarea' || tag === 'select';

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if (typing) return;

      if (e.key >= '1' && e.key <= '8') {
        const idx = Number.parseInt(e.key, 10) - 1;
        if (VIEW_KEYS[idx]) setActiveView(VIEW_KEYS[idx]);
      } else if (e.key === '/') {
        e.preventDefault();
        setPaletteOpen(true);
      } else if (e.key === 'u' || e.key === 'Backspace') {
        if (activeView === 'map' && nodeStack.length > 1) {
          e.preventDefault();
          setNodeStack((prev) => prev.slice(0, -1));
        }
      } else if (e.key === 'r' && !e.metaKey && !e.ctrlKey) {
        if (rawRootPath) void startScan(rawRootPath);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeView, nodeStack.length, rawRootPath, startScan]);

  const currentNode = nodeStack[nodeStack.length - 1] ?? data?.tree ?? null;

  return (
    <div className="flex h-screen overflow-hidden bg-[#09090b] text-[20px] text-[#e8e8ee]">
      <Sidebar
        activeView={activeView}
        onSelectView={setActiveView}
        mounts={data?.mounts ?? []}
        currentRoot={rawRootPath || data?.root_path || ''}
        onSelectMount={(mnt) => {
          void startScan(mnt);
        }}
        baseUnit={baseUnit}
        redactActive={redactActive}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <TopBar
          currentPath={currentNode?.path ?? progress.root_path}
          viewLabel={VIEW_LABELS[activeView]}
          scanning={progress.running}
          onOpenMenu={() => setMobileNavOpen(true)}
          onOpenCommandPalette={() => setPaletteOpen(true)}
          onRescan={() => void startScan(targetInput || rawRootPath || '/')}
        />

        <main className="flex-1 overflow-y-auto px-4 py-4 lg:px-6">
          <div className="mx-auto max-w-[1600px] space-y-4">
            <ErrorBoundary>
              {authRequired ? (
                <div className="mx-auto mt-16 max-w-lg rounded-lg border border-[#26262e] bg-[#111114] p-6">
                  <h2 className="text-[22px] font-semibold text-white">Access token required</h2>
                  <p className="mt-1 text-[20px] text-[#808090]">
                    Enter the server access token configured in DISK_XRAY_AUTH_TOKEN. Kept in memory only.
                  </p>
                  <div className="mt-4 flex gap-2">
                    <input
                      type="password"
                      value={tokenInput}
                      onChange={(e) => setTokenInput(e.target.value)}
                      placeholder="Bearer token"
                      className="h-11 flex-1 rounded-md border border-[#26262e] bg-[#18181d] px-3 font-mono text-[20px] text-white"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        setAuthToken(tokenInput);
                        setAuthRequired(false);
                        void loadScanData(redactActive);
                      }}
                      className="h-11 rounded-md bg-[#d71921] px-4 text-[20px] font-semibold text-white hover:bg-[#b8151c]"
                    >
                      Connect
                    </button>
                  </div>
                </div>
              ) : progress.running || !data ? (
                <ProgressView
                  progress={progress}
                  baseUnit={baseUnit}
                  onCancel={() => void handleCancelScan()}
                  onRetry={() => void startScan(targetInput || rawRootPath || progress.root_path || '/')}
                />
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2.5">
                    <form
                      className="flex min-w-[260px] flex-1 flex-wrap items-center gap-2.5 sm:flex-nowrap"
                      onSubmit={(e) => {
                        e.preventDefault();
                        void startScan(targetInput);
                      }}
                    >
                      <input
                        type="text"
                        value={targetInput}
                        onChange={(e) => setTargetInput(e.target.value)}
                        placeholder="/path/to/inspect"
                        aria-label="Scan target path"
                        className="h-11 min-w-[180px] flex-1 rounded-md border border-[#26262e] bg-[#111114] px-3 font-mono text-[20px] text-white placeholder-[#60606e]"
                      />
                      <label className="inline-flex cursor-pointer items-center gap-2 text-[20px] text-[#9393a2] whitespace-nowrap">
                        <input
                          type="checkbox"
                          checked={crossFs}
                          onChange={(e) => setCrossFs(e.target.checked)}
                          className="h-4 w-4 accent-[#d71921]"
                        />
                        <span>Cross-fs</span>
                      </label>
                      <button
                        type="submit"
                        className="h-11 rounded-md border border-[#26262e] bg-[#18181d] px-4 text-[20px] text-[#e8e8ee] hover:border-[#d71921] whitespace-nowrap"
                      >
                        Scan
                      </button>
                    </form>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setBaseUnit((u) => (u === 1024 ? 1000 : 1024))}
                        className="h-11 rounded-md border border-[#26262e] bg-[#18181d] px-3.5 font-mono text-[20px] text-[#e8e8ee] hover:border-[#d71921] whitespace-nowrap"
                        title="Toggle binary GiB (1024) vs decimal GB (1000)"
                      >
                        {baseUnit === 1024 ? 'GiB' : 'GB'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setRedactActive((v) => !v)}
                        className={`inline-flex h-11 items-center gap-2 rounded-md border px-3.5 text-[20px] transition-colors whitespace-nowrap ${
                          redactActive
                            ? 'border-[#d71921] bg-[#d71921]/14 text-white'
                            : 'border-[#26262e] bg-[#18181d] text-[#9393a2] hover:text-white'
                        }`}
                      >
                        <Shield className="h-4 w-4" />
                        <span>{redactActive ? 'Redacted' : 'Redact'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setSaveModalOpen(true)}
                        className="inline-flex h-11 items-center gap-2 rounded-md border border-[#26262e] bg-[#18181d] px-4 text-[20px] text-[#e8e8ee] hover:border-[#d71921] whitespace-nowrap"
                      >
                        <Camera className="h-4 w-4" />
                        <span>Snapshot</span>
                      </button>
                    </div>
                  </div>

                  <CapacityStrip
                    data={data}
                    baseUnit={baseUnit}
                    onShowUnreadable={() => setUnreadableOpen(true)}
                  />

                  {activeView === 'overview' && (
                    <OverviewView
                      data={data}
                      baseUnit={baseUnit}
                      onNavigate={setActiveView}
                      onScanMount={(m) => void startScan(m)}
                      onInspectFile={(f: FileEntry) => setInspectedItem(f)}
                      onDrillPath={(p) => void drillByPath(p)}
                    />
                  )}

                  {activeView === 'map' && currentNode && (
                    <TreemapView
                      currentNode={currentNode}
                      stack={nodeStack}
                      baseUnit={baseUnit}
                      allowOpen={allowOpen}
                      redactActive={redactActive}
                      onJumpToStackIndex={(idx) => setNodeStack((prev) => prev.slice(0, idx + 1))}
                      onGoUp={() => setNodeStack((prev) => (prev.length > 1 ? prev.slice(0, -1) : prev))}
                      onDrillDir={(n) => void drillIntoNode(n)}
                      onExpandBucket={(p) => void expandBucket(p)}
                      onInspectNode={(n) => setInspectedItem(n)}
                      onCopy={copyText}
                      onOpenExternal={(p) => void handleOpenExternal(p)}
                    />
                  )}

                  {activeView === 'inspector' && (
                    <InspectorView
                      data={data}
                      rawRootPath={rawRootPath}
                      baseUnit={baseUnit}
                      redactActive={redactActive}
                      onInspectFile={(f) => setInspectedItem(f)}
                      onCopy={copyText}
                      onError={showToast}
                    />
                  )}

                  {activeView === 'growth' && (
                    <RecentGrowthView
                      data={data}
                      baseUnit={baseUnit}
                      onDrillPath={(p) => void drillByPath(p)}
                      onInspectFile={(f) => setInspectedItem(f)}
                      onCopy={copyText}
                    />
                  )}

                  {activeView === 'signals' && (
                    <SignalsView
                      data={data}
                      baseUnit={baseUnit}
                      onScanPath={(p) => void startScan(p)}
                      onCopy={copyText}
                    />
                  )}

                  {activeView === 'hygiene' && (
                    <HygieneView
                      data={data}
                      rawRootPath={rawRootPath}
                      baseUnit={baseUnit}
                      redactActive={redactActive}
                      onCopy={copyText}
                      onError={showToast}
                    />
                  )}

                  {activeView === 'snapshots' && (
                    <SnapshotsView
                      baseUnit={baseUnit}
                      redactActive={redactActive}
                      refreshSignal={snapshotRefresh}
                      onOpenSaveModal={() => setSaveModalOpen(true)}
                      onToast={showToast}
                      onError={showToast}
                    />
                  )}

                  {activeView === 'privacy' && (
                    <PrivacyView
                      redactActive={redactActive}
                      onToggleRedact={() => setRedactActive((v) => !v)}
                      onToast={showToast}
                      onError={showToast}
                    />
                  )}
                </>
              )}
            </ErrorBoundary>
          </div>
        </main>
      </div>

      <DetailDrawer
        item={inspectedItem}
        baseUnit={baseUnit}
        redactActive={redactActive}
        allowOpen={allowOpen}
        onClose={() => setInspectedItem(null)}
        onCopy={copyText}
        onDrillDir={(p) => {
          setInspectedItem(null);
          void drillByPath(p);
        }}
        onOpenExternal={(p) => void handleOpenExternal(p)}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        mounts={data?.mounts ?? []}
        signals={data?.signals ?? []}
        baseUnit={baseUnit}
        onNavigate={setActiveView}
        onScanPath={(p) => void startScan(p)}
        onToggleRedact={() => setRedactActive((v) => !v)}
        onToggleUnit={() => setBaseUnit((u) => (u === 1024 ? 1000 : 1024))}
        onOpenSaveSnapshot={() => setSaveModalOpen(true)}
      />

      <Modal
        open={saveModalOpen}
        title="Save metadata snapshot"
        onClose={() => setSaveModalOpen(false)}
        maxWidthClass="max-w-xl"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleSaveSnapshot();
          }}
          className="space-y-4"
        >
          <p className="text-[20px] text-[#9393a2]">
            Stores directory and signal byte totals inside your isolated snapshot directory so you can track future changes.
          </p>
          <input
            type="text"
            value={snapshotLabel}
            onChange={(e) => setSnapshotLabel(e.target.value)}
            placeholder="Optional label (e.g. before package upgrade)"
            className="h-11 w-full rounded-md border border-[#26262e] bg-[#18181d] px-3 text-[20px] text-white placeholder-[#6d6d7b]"
          />
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setSaveModalOpen(false)}
              className="h-11 rounded-md border border-[#26262e] bg-[#18181d] px-4 text-[20px] text-[#c8c8d4]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="h-11 rounded-md bg-[#d71921] px-4 text-[20px] font-semibold text-white hover:bg-[#b8151c]"
            >
              Save snapshot
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={unreadableOpen}
        title={`Unreadable entries (${data?.unreadable_count ?? 0})`}
        onClose={() => setUnreadableOpen(false)}
      >
        <p className="text-[20px] text-[#9393a2]">
          {data?.is_root_user
            ? 'Some kernel or special filesystem entries refused read access.'
            : 'Some directories require elevated permissions to inspect. Run the Python package with sudo on Linux to inspect them read-only:'}
        </p>
        {!data?.is_root_user && (
          <pre className="mt-3 overflow-x-auto rounded-md border border-[#26262e] bg-[#0b0b0e] p-3 font-mono text-[20px] text-[#e8e8ee]">
            sudo python3 -m disk_xray --root
          </pre>
        )}
        <pre className="mt-3 max-h-72 overflow-auto rounded-md border border-[#26262e] bg-[#0b0b0e] p-3 font-mono text-[20px] text-[#a0a0b0]">
          {(data?.unreadable_samples ?? []).join('\n') || 'No samples recorded.'}
        </pre>
      </Modal>

      <Toast message={toastMsg} />
    </div>
  );
}
