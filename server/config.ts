import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

export interface CustomSignalConfig {
  label: string;
  path: string;
  category?: string;
  cmd?: string;
}

export interface LocalUserConfig {
  artifact_dir_names?: string[];
  ignore_globs?: string[];
  redaction_patterns?: string[];
  custom_signals?: CustomSignalConfig[];
  max_depth?: number;
  cross_fs?: boolean;
  redact_default?: boolean;
}

export interface AppConfig {
  host: string;
  port: number;
  authToken: string;
  defaultPath: string;
  allowedRoots: string[];
  stateDir: string;
  configPath: string;
  maxDepth: number;
  crossFs: boolean;
  redactDefault: boolean;
  allowOpen: boolean;
  backendUrl: string;
  logLevel: 'silent' | 'error' | 'info';
  isRootUser: boolean;
  userHome: string;
  localConfig: LocalUserConfig;
  configExists: boolean;
}

export const DEFAULT_ARTIFACT_DIR_NAMES = [
  '.venv',
  'venv',
  'node_modules',
  'target',
  '__pycache__',
  '.git',
  '.conda',
  'dist',
  'build',
  '.next',
  '.cache',
  '.gradle',
  'vendor',
];

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value.trim() === '') return fallback;
  const v = value.trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes' || v === 'on';
}

function parseIntClamped(value: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number.parseInt(value ?? '', 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

export function loadLocalUserConfig(configPath: string): { config: LocalUserConfig; exists: boolean } {
  try {
    if (!fs.existsSync(configPath)) return { config: {}, exists: false };
    const raw = fs.readFileSync(configPath, 'utf-8');
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { config: {}, exists: true };
    }
    const obj = parsed as Record<string, unknown>;
    const config: LocalUserConfig = {};
    if (Array.isArray(obj.artifact_dir_names)) {
      config.artifact_dir_names = obj.artifact_dir_names.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 64);
    }
    if (Array.isArray(obj.ignore_globs)) {
      config.ignore_globs = obj.ignore_globs.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 128);
    }
    if (Array.isArray(obj.redaction_patterns)) {
      config.redaction_patterns = obj.redaction_patterns.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 128);
    }
    if (Array.isArray(obj.custom_signals)) {
      config.custom_signals = obj.custom_signals
        .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'))
        .map((x) => ({
          label: String(x.label ?? '').slice(0, 80),
          path: String(x.path ?? ''),
          category: typeof x.category === 'string' ? x.category.slice(0, 60) : 'Custom',
          cmd: typeof x.cmd === 'string' ? x.cmd.slice(0, 240) : '',
        }))
        .filter((s) => s.label && s.path && path.isAbsolute(s.path));
    }
    if (typeof obj.max_depth === 'number') {
      config.max_depth = Math.max(2, Math.min(8, Math.floor(obj.max_depth)));
    }
    if (typeof obj.cross_fs === 'boolean') config.cross_fs = obj.cross_fs;
    if (typeof obj.redact_default === 'boolean') config.redact_default = obj.redact_default;
    return { config, exists: true };
  } catch {
    return { config: {}, exists: false };
  }
}

export function loadConfig(): AppConfig {
  const userHome = os.homedir() || process.cwd();
  const isRootUser = typeof process.geteuid === 'function' ? process.geteuid() === 0 : false;

  const configPath = process.env.DISK_XRAY_CONFIG_PATH?.trim()
    ? path.resolve(process.env.DISK_XRAY_CONFIG_PATH.trim())
    : path.join(userHome, '.config', 'disk-xray', 'config.json');

  const { config: localConfig, exists: configExists } = loadLocalUserConfig(configPath);

  const stateDir = process.env.DISK_XRAY_STATE_DIR?.trim()
    ? path.resolve(process.env.DISK_XRAY_STATE_DIR.trim())
    : path.join(userHome, '.local', 'share', 'disk-xray', 'snapshots');

  const allowedRoots = (process.env.DISK_XRAY_ALLOWED_ROOTS ?? '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => path.resolve(p));

  const envDefaultPath = process.env.DISK_XRAY_DEFAULT_PATH?.trim();
  const candidateDefault = envDefaultPath ? path.resolve(envDefaultPath) : process.cwd();
  const defaultPath = fs.existsSync(candidateDefault) && fs.statSync(candidateDefault).isDirectory()
    ? candidateDefault
    : userHome;

  const logRaw = (process.env.DISK_XRAY_LOG_LEVEL ?? 'info').trim().toLowerCase();
  const logLevel: 'silent' | 'error' | 'info' =
    logRaw === 'silent' || logRaw === 'error' ? logRaw : 'info';

  return {
    host: (process.env.DISK_XRAY_HOST ?? '127.0.0.1').trim() || '127.0.0.1',
    port: parseIntClamped(process.env.PORT ?? process.env.DISK_XRAY_PORT, 3000, 1, 65535),
    authToken: (process.env.DISK_XRAY_AUTH_TOKEN ?? '').trim(),
    defaultPath,
    allowedRoots,
    stateDir,
    configPath,
    maxDepth: parseIntClamped(process.env.DISK_XRAY_MAX_DEPTH, localConfig.max_depth ?? 5, 2, 8),
    crossFs: parseBool(process.env.DISK_XRAY_CROSS_FS, localConfig.cross_fs ?? false),
    redactDefault: parseBool(process.env.DISK_XRAY_REDACT_DEFAULT, localConfig.redact_default ?? false),
    allowOpen: !isRootUser && parseBool(process.env.DISK_XRAY_ALLOW_OPEN, true),
    backendUrl: (process.env.DISK_XRAY_BACKEND_URL ?? '').trim().replace(/\/+$/, ''),
    logLevel,
    isRootUser,
    userHome,
    localConfig,
    configExists,
  };
}

export function isPathWithinAllowedRoots(targetPath: string, allowedRoots: string[]): boolean {
  if (allowedRoots.length === 0) return true;
  const resolved = path.resolve(targetPath);
  return allowedRoots.some((root) => resolved === root || resolved.startsWith(root.endsWith(path.sep) ? root : root + path.sep));
}

export function getEnvReference(cfg: AppConfig): Array<{ key: string; description: string; value_preview: string }> {
  return [
    { key: 'DISK_XRAY_HOST', description: 'Bind address (keep 127.0.0.1 for local-only use)', value_preview: cfg.host },
    { key: 'PORT', description: 'HTTP server port', value_preview: String(cfg.port) },
    { key: 'DISK_XRAY_AUTH_TOKEN', description: 'Optional Bearer token for /api/* routes', value_preview: cfg.authToken ? 'configured (hidden)' : 'not set' },
    { key: 'DISK_XRAY_DEFAULT_PATH', description: 'Initial directory scanned at startup', value_preview: cfg.defaultPath },
    { key: 'DISK_XRAY_ALLOWED_ROOTS', description: 'Comma-separated scan directory allowlist', value_preview: cfg.allowedRoots.length ? `${cfg.allowedRoots.length} root(s)` : 'unrestricted' },
    { key: 'DISK_XRAY_STATE_DIR', description: 'Snapshot storage directory', value_preview: cfg.stateDir },
    { key: 'DISK_XRAY_CONFIG_PATH', description: 'Local editable user profile path', value_preview: cfg.configPath },
    { key: 'DISK_XRAY_MAX_DEPTH', description: 'Initial in-memory tree depth (2–8)', value_preview: String(cfg.maxDepth) },
    { key: 'DISK_XRAY_CROSS_FS', description: 'Cross mount boundaries during scans', value_preview: String(cfg.crossFs) },
    { key: 'DISK_XRAY_REDACT_DEFAULT', description: 'Enable redaction mode on initial load', value_preview: String(cfg.redactDefault) },
    { key: 'DISK_XRAY_ALLOW_OPEN', description: 'Allow desktop file manager launch (non-root only)', value_preview: String(cfg.allowOpen) },
    { key: 'DISK_XRAY_BACKEND_URL', description: 'Optional proxy URL to standalone Python daemon', value_preview: cfg.backendUrl ? 'configured' : 'built-in Express' },
  ];
}
