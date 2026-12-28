import fs from 'node:fs';
import path from 'node:path';
import type { MountInfo } from '../src/shared/types.ts';

export const VIRTUAL_FS_TYPES = new Set([
  'proc', 'sysfs', 'devtmpfs', 'devpts', 'tmpfs', 'cgroup', 'cgroup2',
  'squashfs', 'overlay', 'fuse.portal', 'nsfs', 'tracefs', 'debugfs',
  'securityfs', 'pstore', 'bpf', 'mqueue', 'hugetlbfs', 'configfs',
  'fusectl', 'autofs', 'rpc_pipefs', 'efivarfs', 'binfmt_misc',
  'ramfs', 'fuse.gvfsd-fuse', 'fuse.lxcfs',
]);

export const VIRTUAL_PREFIXES = ['/proc', '/sys', '/dev', '/run', '/snap'];

export const REAL_FS_TYPES = new Set([
  'btrfs', 'zfs', 'ext4', 'ext3', 'ext2', 'xfs', 'f2fs', 'ntfs3', 'vfat', 'fuseblk', 'apfs', 'exfat',
]);

export function isVirtualPath(targetPath: string): boolean {
  for (const prefix of VIRTUAL_PREFIXES) {
    if (targetPath === prefix || targetPath.startsWith(`${prefix}/`)) {
      return true;
    }
  }
  return false;
}

function unescapeMountPath(raw: string): string {
  return raw
    .replace(/\\040/g, ' ')
    .replace(/\\011/g, '\t')
    .replace(/\\012/g, '\n')
    .replace(/\\134/g, '\\');
}

function statMount(mnt: string, device: string, fstype: string): MountInfo | null {
  try {
    const sf = fs.statfsSync(mnt);
    const bsize = Number(sf.bsize) || 4096;
    const total = Number(sf.blocks) * bsize;
    if (!Number.isFinite(total) || total <= 0) return null;
    const freeAll = Number(sf.bfree) * bsize;
    const avail = Number(sf.bavail) * bsize;
    const inodesTotal = Number(sf.files) || 0;
    const inodesAvail = Number(sf.ffree) || 0;
    return {
      mount: mnt,
      device,
      fstype,
      total,
      used: Math.max(0, total - freeAll),
      avail: Math.max(0, avail),
      reserved: Math.max(0, freeAll - avail),
      inodes_total: inodesTotal > 0 ? inodesTotal : undefined,
      inodes_avail: inodesTotal > 0 ? inodesAvail : undefined,
      inodes_used: inodesTotal > 0 ? Math.max(0, inodesTotal - inodesAvail) : undefined,
    };
  } catch {
    return null;
  }
}

export function getRealMounts(): MountInfo[] {
  const mounts: MountInfo[] = [];
  const seen = new Set<string>();

  try {
    const content = fs.readFileSync('/proc/mounts', 'utf-8');
    for (const line of content.split('\n')) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 3) continue;
      const dev = parts[0];
      const mnt = unescapeMountPath(parts[1]);
      const fstype = parts[2];

      if (VIRTUAL_FS_TYPES.has(fstype) || isVirtualPath(mnt)) continue;
      if (!dev.startsWith('/dev/') && !REAL_FS_TYPES.has(fstype)) continue;
      if (seen.has(mnt)) continue;
      seen.add(mnt);

      const info = statMount(mnt, dev, fstype);
      if (info) mounts.push(info);
    }
  } catch {
    // Non-Linux or restricted /proc/mounts fallback below
  }

  if (mounts.length === 0) {
    const rootFallback = statMount('/', 'root', 'overlay');
    if (rootFallback) mounts.push(rootFallback);
  }

  mounts.sort((a, b) => {
    if (a.mount === '/') return -1;
    if (b.mount === '/') return 1;
    return b.total - a.total;
  });

  return mounts;
}

export function getMountForPath(targetPath: string, mounts?: MountInfo[]): MountInfo | null {
  let resolved = path.resolve(targetPath);
  try {
    resolved = fs.realpathSync(resolved);
  } catch {
    // keep resolved
  }
  const list = mounts ?? getRealMounts();
  let best: MountInfo | null = null;
  for (const m of list) {
    const mp = m.mount === '/' ? '/' : m.mount.replace(/\/+$/, '');
    if (resolved === mp || mp === '/' || resolved.startsWith(`${mp}/`)) {
      if (!best || mp.length > best.mount.length) {
        best = m;
      }
    }
  }
  return best;
}
