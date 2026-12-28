import type {
  ConfigInfo,
  DiffResult,
  DuplicateStatus,
  PackageOwnerResult,
  ScanPayload,
  ScanProgress,
  SnapshotSummary,
  SubtreeQueryResponse,
  TreeNode,
} from '../shared/types';

let memoryAuthToken = '';

export function setAuthToken(token: string): void {
  memoryAuthToken = token.trim();
}

export function getAuthToken(): string {
  return memoryAuthToken;
}

async function requestJson<T>(url: string, init: RequestInit = {}, redact = false): Promise<T> {
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string> | undefined),
  };
  if (memoryAuthToken) {
    headers['Authorization'] = `Bearer ${memoryAuthToken}`;
  }
  if (redact) {
    headers['X-Disk-Xray-Redact'] = '1';
  }
  if (init.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(url, { ...init, headers });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = null;
  }
  if (!res.ok) {
    const msg =
      parsed && typeof parsed === 'object' && 'error' in parsed && typeof (parsed as { error: unknown }).error === 'string'
        ? (parsed as { error: string }).error
        : `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return parsed as T;
}

export const api = {
  getStatus: (redact = false) => requestJson<ScanProgress>(`/api/status?redact=${redact ? '1' : '0'}`, {}, redact),
  getData: (redact = false) => requestJson<ScanPayload>(`/api/data?redact=${redact ? '1' : '0'}`, {}, redact),
  listDir: (dirPath: string, redact = false, limit = 500) =>
    requestJson<TreeNode>(`/api/listdir?path=${encodeURIComponent(dirPath)}&limit=${limit}&redact=${redact ? '1' : '0'}`, {}, redact),
  expandBucket: (dirPath: string, redact = false) =>
    requestJson<TreeNode>(`/api/expand?path=${encodeURIComponent(dirPath)}&redact=${redact ? '1' : '0'}`, {}, redact),
  querySubtree: (
    params: {
      path?: string;
      q?: string;
      regex?: boolean;
      ext?: string;
      min_bytes?: number;
      sparse?: boolean;
      hidden?: boolean;
      hardlinked?: boolean;
      limit?: number;
    },
    redact = false
  ) => {
    const qs = new URLSearchParams();
    if (params.path) qs.set('path', params.path);
    if (params.q) qs.set('q', params.q);
    if (params.regex) qs.set('regex', '1');
    if (params.ext) qs.set('ext', params.ext);
    if (params.min_bytes) qs.set('min_bytes', String(params.min_bytes));
    if (params.sparse) qs.set('sparse', '1');
    if (params.hidden) qs.set('hidden', '1');
    if (params.hardlinked) qs.set('hardlinked', '1');
    if (params.limit) qs.set('limit', String(params.limit));
    qs.set('redact', redact ? '1' : '0');
    return requestJson<SubtreeQueryResponse>(`/api/subtree?${qs.toString()}`, {}, redact);
  },
  rescan: (payload: { path: string; cross_fs?: boolean; max_depth?: number }) =>
    requestJson<{ ok: boolean }>('/api/rescan', { method: 'POST', body: JSON.stringify(payload) }),
  cancelScan: () => requestJson<{ ok: boolean }>('/api/cancel', { method: 'POST', body: '{}' }),
  getDuplicates: (redact = false) =>
    requestJson<DuplicateStatus>(`/api/duplicates?redact=${redact ? '1' : '0'}`, {}, redact),
  startDuplicates: (path: string, minBytes: number) =>
    requestJson<{ ok: boolean }>('/api/duplicates/start', {
      method: 'POST',
      body: JSON.stringify({ path, min_bytes: minBytes }),
    }),
  cancelDuplicates: () => requestJson<{ ok: boolean }>('/api/duplicates/cancel', { method: 'POST', body: '{}' }),
  getPackageOwner: (filePath: string, redact = false) =>
    requestJson<PackageOwnerResult>(`/api/package-owner?path=${encodeURIComponent(filePath)}&redact=${redact ? '1' : '0'}`, {}, redact),
  listSnapshots: (redact = false) =>
    requestJson<SnapshotSummary[]>(`/api/snapshots?redact=${redact ? '1' : '0'}`, {}, redact),
  saveSnapshot: (label: string) =>
    requestJson<{ ok: boolean; id: string; label: string }>('/api/snapshot', {
      method: 'POST',
      body: JSON.stringify({ label }),
    }),
  deleteSnapshot: (id: string) =>
    requestJson<{ ok: boolean }>(`/api/snapshot/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  diffSnapshots: (a: string, b: string, redact = false) =>
    requestJson<DiffResult>(
      `/api/diff?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}&redact=${redact ? '1' : '0'}`,
      {},
      redact
    ),
  getConfig: (redact = false) =>
    requestJson<ConfigInfo>(`/api/config?redact=${redact ? '1' : '0'}`, {}, redact),
  initConfig: () =>
    requestJson<{ ok: boolean; path: string; created: boolean; message: string }>('/api/config/init', {
      method: 'POST',
      body: '{}',
    }),
  openPath: (dirPath: string) =>
    requestJson<{ ok: boolean }>('/api/open', { method: 'POST', body: JSON.stringify({ path: dirPath }) }),
  exportJson: async (redact: boolean): Promise<string> => {
    const headers: Record<string, string> = {};
    if (memoryAuthToken) headers['Authorization'] = `Bearer ${memoryAuthToken}`;
    if (redact) headers['X-Disk-Xray-Redact'] = '1';
    const res = await fetch(`/api/export?redact=${redact ? '1' : '0'}`, { headers });
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    return res.text();
  },
};
