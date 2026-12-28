/**
 * Shared API & forensic data types for Disk X-Ray.
 * Mirrored identically by the zero-dependency Python 3 backend package.
 */

export type ViewId =
  | 'overview'
  | 'map'
  | 'inspector'
  | 'growth'
  | 'signals'
  | 'hygiene'
  | 'snapshots'
  | 'privacy';

export type EntryKind = 'dir' | 'file' | 'symlink' | 'special' | 'bucket';

export type WindowDays = 1 | 3 | 7 | 14 | 30;
export type RecentMode = 'x' | 'm' | 'c';
export type MapMetric = 'alloc' | 'app' | 'files' | 'sparse' | 'recent_x' | 'recent_m' | 'recent_c';
export type MapColorMode = 'age' | 'recent' | 'depth' | 'kind';
export type MapLayoutMode = 'treemap' | 'icicle';

export interface MountInfo {
  mount: string;
  device: string;
  fstype: string;
  total: number;
  used: number;
  avail: number;
  reserved: number;
  inodes_total?: number;
  inodes_used?: number;
  inodes_avail?: number;
}

export interface AgeBucket {
  label: string;
  min_days: number;
  max_days: number | null;
  alloc: number;
  files: number;
}

export interface TreeNode {
  name: string;
  path: string;
  is_dir: boolean;
  kind?: EntryKind;
  is_bucket?: boolean;
  live?: boolean;
  truncated?: boolean;
  truncated_count?: number;
  alloc: number;
  app: number;
  sparse_delta?: number;
  files: number;
  dirs: number;
  uid?: number;
  gid?: number;
  owner?: string;
  group?: string;
  mode?: string;
  mode_octal?: string;
  nlink?: number;
  hidden?: boolean;
  symlink_target?: string;
  broken_symlink?: boolean;
  mtime_max: number;
  ctime_max: number;
  atime_max?: number;
  recent_m: number[];
  recent_c: number[];
  recent_x: number[];
  age_alloc?: number[];
  age_files?: number[];
  children: TreeNode[];
}

export interface FileEntry {
  path: string;
  name: string;
  kind?: EntryKind;
  alloc: number;
  app: number;
  sparse_delta?: number;
  mtime: number;
  ctime: number;
  atime?: number;
  uid?: number;
  gid?: number;
  owner?: string;
  group?: string;
  mode?: string;
  mode_octal?: string;
  nlink?: number;
  hidden?: boolean;
  ext?: string;
  depth?: number;
}

export interface RecentDirEntry {
  path: string;
  name: string;
  depth: number;
  alloc: number;
  files: number;
  recent_m: number[];
  recent_c: number[];
  recent_x: number[];
  leaf_m: boolean[];
  leaf_c: boolean[];
  leaf_x: boolean[];
}

export interface SignalEntry {
  label: string;
  path: string;
  category: string;
  alloc: number;
  app: number;
  files: number;
  recent_7d: number | null;
  unreadable: number;
  hardlinks_saved: number;
  cmd: string;
  source: 'scan' | 'probe' | 'config';
  discovered_by?: string;
}

export interface ArtifactEntry {
  name: string;
  path: string;
  alloc: number;
  files: number;
}

export interface ExtensionEntry {
  ext: string;
  alloc: number;
  app?: number;
  files: number;
}

export interface DeletedOpenEntry {
  cmd: string;
  pid: string;
  user: string;
  size: number;
  name: string;
}

export interface BrokenSymlinkEntry {
  path: string;
  target: string;
  mtime: number;
}

export interface EmptyDirEntry {
  path: string;
  mtime: number;
  hidden: boolean;
}

export interface HostSummary {
  distro: string;
  kernel: string;
  arch: string;
  hostname_redacted: string;
  home_path: string;
  package_managers: string[];
  detected_runtimes: string[];
  xdg_dirs: Record<string, string>;
  config_path: string;
  config_exists: boolean;
}

export interface ScanPayload {
  api_version: string;
  backend: 'express' | 'python';
  generated_at: number;
  root_path: string;
  is_root_user: boolean;
  cross_fs: boolean;
  max_depth: number;
  elapsed_s: number;
  files_scanned: number;
  dirs_scanned: number;
  symlinks_scanned: number;
  broken_symlinks_count: number;
  empty_dirs_count: number;
  sparse_files_count: number;
  sparse_apparent_extra: number;
  hidden_files_count: number;
  hidden_alloc: number;
  bytes_scanned: number;
  apparent_scanned: number;
  hardlinks_saved: number;
  unreadable_count: number;
  unreadable_samples: string[];
  mounts: MountInfo[];
  root_mount: MountInfo | null;
  tree: TreeNode;
  top_files: FileEntry[];
  top_sparse_files: FileEntry[];
  recent_files: {
    m: FileEntry[];
    c: FileEntry[];
    x: FileEntry[];
  };
  recent_dirs: RecentDirEntry[];
  age_buckets: AgeBucket[];
  signals: SignalEntry[];
  artifacts: ArtifactEntry[];
  extensions: ExtensionEntry[];
  deleted_open: DeletedOpenEntry[];
  broken_symlinks: BrokenSymlinkEntry[];
  empty_dirs: EmptyDirEntry[];
  top_dirs_map: Record<string, number>;
  windows_days: number[];
  host: HostSummary;
  redaction_active: boolean;
  redaction_rules_count: number;
}

export interface ScanProgress {
  running: boolean;
  done: boolean;
  cancelled: boolean;
  phase: string;
  root_path: string;
  files_scanned: number;
  dirs_scanned: number;
  bytes_scanned: number;
  current_path: string;
  elapsed_s: number;
  error: string | null;
  scan_id: number;
}

export interface DuplicateGroup {
  hash: string;
  size: number;
  count: number;
  reclaimable: number;
  paths: string[];
}

export interface DuplicateStatus {
  running: boolean;
  done: boolean;
  cancelled: boolean;
  phase: string;
  root_path: string;
  min_bytes: number;
  candidates_found: number;
  files_hashed: number;
  groups_found: number;
  reclaimable_total: number;
  skipped_sensitive: number;
  skipped_unreadable: number;
  elapsed_s: number;
  error: string | null;
  groups: DuplicateGroup[];
}

export interface SnapshotSummary {
  id: string;
  label: string;
  generated_at: number;
  root_path: string;
  bytes_scanned: number;
  files_scanned?: number;
  used: number | null;
  avail: number | null;
}

export interface DiffRow {
  path: string;
  label?: string;
  a: number;
  b: number;
  delta: number;
}

export interface DiffResult {
  a_meta: { label: string; generated_at: number; used: number | null; bytes_scanned: number };
  b_meta: { label: string; generated_at: number; used: number | null; bytes_scanned: number };
  used_delta: number | null;
  scanned_delta: number;
  dirs: DiffRow[];
  signals: DiffRow[];
}

export interface PackageOwnerResult {
  path: string;
  managed: boolean;
  manager: string | null;
  package_name: string | null;
  detail: string;
}

export interface ConfigInfo {
  backend: 'express' | 'python';
  auth_required: boolean;
  allow_open: boolean;
  is_root_user: boolean;
  default_path: string;
  allowed_roots: string[];
  state_dir: string;
  config_path: string;
  config_exists: boolean;
  max_depth: number;
  cross_fs: boolean;
  redact_default: boolean;
  proxy_active: boolean;
  redaction_patterns: string[];
  artifact_dir_names: string[];
  ignore_globs: string[];
  custom_signals: Array<{ label: string; path: string; category?: string; cmd?: string }>;
  env_keys_reference: Array<{ key: string; description: string; value_preview: string }>;
}

export interface SubtreeQueryResponse {
  root_path: string;
  total_matched: number;
  truncated: boolean;
  items: FileEntry[];
}
