import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { HostSummary, PackageOwnerResult } from '../src/shared/types.ts';
import type { AppConfig } from './config.ts';

const execFileAsync = promisify(execFile);

export interface SignalDefinition {
  label: string;
  path: string;
  category: string;
  cmd: string;
  source: 'probe' | 'config';
  discovered_by?: string;
}

function readOsRelease(): string {
  try {
    const raw = fs.readFileSync('/etc/os-release', 'utf-8');
    const match = raw.match(/^PRETTY_NAME="?([^"\n]+)"?/m);
    return match ? match[1] : 'Linux';
  } catch {
    return `${os.type()} ${os.release()}`;
  }
}

function binaryExists(name: string): boolean {
  const pathEnv = process.env.PATH ?? '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return true;
    } catch {
      // continue
    }
  }
  return false;
}

function readXdgDirs(home: string): Record<string, string> {
  const defaults: Record<string, string> = {
    cache: path.resolve(process.env.XDG_CACHE_HOME || path.join(home, '.cache')),
    data: path.resolve(process.env.XDG_DATA_HOME || path.join(home, '.local', 'share')),
    config: path.resolve(process.env.XDG_CONFIG_HOME || path.join(home, '.config')),
    state: path.resolve(process.env.XDG_STATE_HOME || path.join(home, '.local', 'state')),
  };
  return defaults;
}

export function discoverHost(cfg: AppConfig): HostSummary {
  const pkgManagers = ['apt', 'dpkg', 'dnf', 'rpm', 'pacman', 'zypper', 'apk', 'flatpak', 'snap', 'nix'].filter(binaryExists);
  const runtimes = ['node', 'npm', 'pnpm', 'yarn', 'bun', 'python3', 'pip', 'uv', 'cargo', 'rustc', 'go', 'docker', 'podman', 'conda', 'ollama'].filter(binaryExists);
  const host = os.hostname();
  const maskedHost = host ? `${host.slice(0, 2)}${'•'.repeat(Math.max(3, Math.min(6, host.length - 2)))}` : 'host';

  return {
    distro: readOsRelease(),
    kernel: os.release(),
    arch: os.arch(),
    hostname_redacted: maskedHost,
    home_path: cfg.userHome,
    package_managers: pkgManagers,
    detected_runtimes: runtimes,
    xdg_dirs: readXdgDirs(cfg.userHome),
    config_path: cfg.configPath,
    config_exists: cfg.configExists,
  };
}

/**
 * Universal Linux FHS/XDG + auto-detected runtime signal definitions.
 * Contains ZERO personal paths or machine-specific app names.
 */
export function buildSignalDefinitions(cfg: AppConfig): SignalDefinition[] {
  const home = cfg.userHome;
  const xdg = readXdgDirs(home);
  const defs: SignalDefinition[] = [
    // System (FHS standard)
    { label: 'System Logs', path: '/var/log', category: 'System', cmd: "du -sh /var/log/* 2>/dev/null | sort -hr | head -n 15", source: 'probe', discovered_by: 'FHS' },
    { label: 'Systemd Journal', path: '/var/log/journal', category: 'System', cmd: 'journalctl --disk-usage', source: 'probe', discovered_by: 'FHS' },
    { label: 'Temporary Files (/tmp)', path: '/tmp', category: 'System', cmd: 'du -sh /tmp/* 2>/dev/null | sort -hr | head -n 15', source: 'probe', discovered_by: 'FHS' },
    { label: 'Variable Cache (/var/cache)', path: '/var/cache', category: 'System', cmd: 'du -sh /var/cache/* 2>/dev/null | sort -hr | head -n 15', source: 'probe', discovered_by: 'FHS' },
    { label: 'APT Archives', path: '/var/cache/apt/archives', category: 'Package Managers', cmd: 'du -sh /var/cache/apt/archives', source: 'probe', discovered_by: 'apt' },
    { label: 'Pacman Package Cache', path: '/var/cache/pacman/pkg', category: 'Package Managers', cmd: 'du -sh /var/cache/pacman/pkg', source: 'probe', discovered_by: 'pacman' },
    { label: 'DNF Cache', path: '/var/cache/dnf', category: 'Package Managers', cmd: 'du -sh /var/cache/dnf', source: 'probe', discovered_by: 'dnf' },
    { label: 'System Flatpak', path: '/var/lib/flatpak', category: 'Package Managers', cmd: 'flatpak list --columns=name,size', source: 'probe', discovered_by: 'flatpak' },
    { label: 'Snap Packages', path: '/var/lib/snapd', category: 'Package Managers', cmd: 'du -sh /var/lib/snapd/snaps/* 2>/dev/null | sort -hr', source: 'probe', discovered_by: 'snap' },
    { label: 'Nix Store', path: '/nix/store', category: 'Package Managers', cmd: 'du -sh /nix/store', source: 'probe', discovered_by: 'nix' },
    { label: 'Container Storage (Docker)', path: '/var/lib/docker', category: 'Containers & VMs', cmd: 'docker system df', source: 'probe', discovered_by: 'docker' },
    { label: 'Container Storage (Podman)', path: '/var/lib/containers', category: 'Containers & VMs', cmd: 'podman system df', source: 'probe', discovered_by: 'podman' },
    { label: 'Swap File', path: '/swapfile', category: 'System', cmd: 'swapon --show', source: 'probe', discovered_by: 'FHS' },
    { label: 'Boot Partition (/boot)', path: '/boot', category: 'System', cmd: 'ls -lh /boot', source: 'probe', discovered_by: 'FHS' },

    // Standard XDG user directories
    { label: 'User Cache (XDG_CACHE_HOME)', path: xdg.cache, category: 'User XDG', cmd: "du -sh ~/.cache/* 2>/dev/null | sort -hr | head -n 20", source: 'probe', discovered_by: 'XDG' },
    { label: 'User Data (XDG_DATA_HOME)', path: xdg.data, category: 'User XDG', cmd: "du -sh ~/.local/share/* 2>/dev/null | sort -hr | head -n 20", source: 'probe', discovered_by: 'XDG' },
    { label: 'User Flatpak', path: path.join(xdg.data, 'flatpak'), category: 'Package Managers', cmd: 'flatpak list --user --columns=name,size', source: 'probe', discovered_by: 'flatpak' },
    { label: 'Trash Bin', path: path.join(xdg.data, 'Trash'), category: 'User XDG', cmd: "du -sh ~/.local/share/Trash/files/* 2>/dev/null | sort -hr", source: 'probe', discovered_by: 'XDG' },
    { label: 'Downloads', path: path.join(home, 'Downloads'), category: 'User XDG', cmd: 'ls -lhS ~/Downloads | head -n 20', source: 'probe', discovered_by: 'XDG' },

    // Universal Developer Toolchain Caches
    { label: 'npm Cache', path: path.join(home, '.npm'), category: 'Dev Toolchains', cmd: 'du -sh ~/.npm/* 2>/dev/null | sort -hr', source: 'probe', discovered_by: 'npm' },
    { label: 'pnpm Store', path: path.join(xdg.data, 'pnpm'), category: 'Dev Toolchains', cmd: 'pnpm store status', source: 'probe', discovered_by: 'pnpm' },
    { label: 'pip Cache', path: path.join(xdg.cache, 'pip'), category: 'Dev Toolchains', cmd: 'du -sh ~/.cache/pip', source: 'probe', discovered_by: 'pip' },
    { label: 'uv Cache', path: path.join(xdg.cache, 'uv'), category: 'Dev Toolchains', cmd: 'du -sh ~/.cache/uv/* 2>/dev/null | sort -hr', source: 'probe', discovered_by: 'uv' },
    { label: 'Cargo Cache', path: path.join(home, '.cargo'), category: 'Dev Toolchains', cmd: 'du -sh ~/.cargo/* 2>/dev/null | sort -hr', source: 'probe', discovered_by: 'cargo' },
    { label: 'Rustup Toolchains', path: path.join(home, '.rustup'), category: 'Dev Toolchains', cmd: 'rustup toolchain list', source: 'probe', discovered_by: 'rustup' },
    { label: 'Go Module Cache', path: path.join(home, 'go', 'pkg'), category: 'Dev Toolchains', cmd: 'go env GOMODCACHE', source: 'probe', discovered_by: 'go' },
    { label: 'HuggingFace Cache', path: path.join(xdg.cache, 'huggingface'), category: 'ML & Models', cmd: 'du -sh ~/.cache/huggingface/hub/* 2>/dev/null | sort -hr', source: 'probe', discovered_by: 'cache' },
    { label: 'Ollama User Models', path: path.join(home, '.ollama', 'models'), category: 'ML & Models', cmd: 'ollama list', source: 'probe', discovered_by: 'ollama' },
    { label: 'Ollama System Models', path: '/usr/share/ollama/.ollama/models', category: 'ML & Models', cmd: 'ollama list', source: 'probe', discovered_by: 'ollama' },
    { label: 'Playwright Browsers', path: path.join(xdg.cache, 'ms-playwright'), category: 'Dev Toolchains', cmd: 'du -sh ~/.cache/ms-playwright/* 2>/dev/null | sort -hr', source: 'probe', discovered_by: 'cache' },
    { label: 'Conda Envs', path: path.join(home, '.conda'), category: 'Dev Toolchains', cmd: 'conda env list', source: 'probe', discovered_by: 'conda' },
    { label: 'User Container Storage', path: path.join(xdg.data, 'containers'), category: 'Containers & VMs', cmd: 'podman system df', source: 'probe', discovered_by: 'podman' },
  ];

  // Append user-defined signals strictly from external local config
  for (const custom of cfg.localConfig.custom_signals ?? []) {
    defs.push({
      label: custom.label,
      path: custom.path,
      category: custom.category || 'Custom Local Config',
      cmd: custom.cmd || `du -sh '${custom.path.replace(/'/g, "'\\''")}'`,
      source: 'config',
      discovered_by: 'local config',
    });
  }

  return defs;
}

/**
 * Read-only lookup answering "did my distro package manager install this path?"
 * Uses fixed argument arrays (never shell execution).
 */
export async function lookupPackageOwner(targetPath: string): Promise<PackageOwnerResult> {
  const resolved = path.resolve(targetPath);

  if (binaryExists('dpkg')) {
    try {
      const { stdout } = await execFileAsync('dpkg', ['-S', resolved], { timeout: 3000 });
      const line = stdout.trim().split('\n')[0] ?? '';
      if (line.includes(':')) {
        const pkg = line.split(':')[0].trim();
        return { path: resolved, managed: true, manager: 'dpkg', package_name: pkg, detail: line };
      }
    } catch {
      // not owned by dpkg
    }
  }

  if (binaryExists('pacman')) {
    try {
      const { stdout } = await execFileAsync('pacman', ['-Qo', resolved], { timeout: 3000 });
      const line = stdout.trim();
      if (line) {
        return { path: resolved, managed: true, manager: 'pacman', package_name: line, detail: line };
      }
    } catch {
      // not owned by pacman
    }
  }

  if (binaryExists('rpm')) {
    try {
      const { stdout } = await execFileAsync('rpm', ['-qf', resolved], { timeout: 3000 });
      const line = stdout.trim();
      if (line && !line.includes('not owned')) {
        return { path: resolved, managed: true, manager: 'rpm', package_name: line, detail: line };
      }
    } catch {
      // not owned by rpm
    }
  }

  return {
    path: resolved,
    managed: false,
    manager: null,
    package_name: null,
    detail: 'Not matched to any installed system package database (dpkg/pacman/rpm).',
  };
}

export function initializeLocalConfig(cfg: AppConfig): { ok: boolean; path: string; created: boolean; message: string } {
  if (fs.existsSync(cfg.configPath)) {
    return {
      ok: true,
      path: cfg.configPath,
      created: false,
      message: 'Local configuration profile already exists.',
    };
  }
  const template = {
    _comment: 'Disk X-Ray local profile (kept outside git repo). Edit to add personal paths or redaction rules.',
    max_depth: cfg.maxDepth,
    cross_fs: cfg.crossFs,
    redact_default: false,
    artifact_dir_names: ['.venv', 'venv', 'node_modules', 'target', '__pycache__', '.git', 'dist', 'build', 'vendor'],
    ignore_globs: [],
    redaction_patterns: [],
    custom_signals: [],
  };
  fs.mkdirSync(path.dirname(cfg.configPath), { recursive: true });
  fs.writeFileSync(cfg.configPath, JSON.stringify(template, null, 2) + '\n', 'utf-8');
  return {
    ok: true,
    path: cfg.configPath,
    created: true,
    message: 'Initialized universal local profile template.',
  };
}
