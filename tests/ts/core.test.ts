import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  computeIcicleLayout,
  computeSquarifiedTreemap,
  formatBytes,
  formatCsvCell,
  shellQuote,
  sparseRatio,
} from '../../src/shared/treemap.ts';
import type { TreeNode } from '../../src/shared/types.ts';
import { PrivacyRedactor } from '../../server/redactor.ts';
import { computeDiff, deleteSnapshot, resolveSafeSnapshotPath, saveSnapshot } from '../../server/snapshots.ts';

function sampleNode(name: string, p: string, alloc: number, children: TreeNode[] = []): TreeNode {
  return {
    name,
    path: p,
    is_dir: children.length > 0,
    alloc,
    app: alloc,
    files: children.length || 1,
    dirs: children.filter((c) => c.is_dir).length,
    mtime_max: 0,
    ctime_max: 0,
    recent_m: [0, 0, 0, 0, 0],
    recent_c: [0, 0, 0, 0, 0],
    recent_x: [0, 0, 0, 0, 0],
    children,
  };
}

test('formatBytes supports binary GiB and decimal GB with signs', () => {
  assert.equal(formatBytes(1024, 1024), '1.00 KiB');
  assert.equal(formatBytes(1000, 1000), '1.00 KB');
  assert.equal(formatBytes(-2048, 1024, true), '-2.00 KiB');
  assert.equal(formatBytes(2048, 1024, true), '+2.00 KiB');
});

test('sparseRatio detects sparse gap accurately', () => {
  assert.equal(sparseRatio(0, 0), null);
  assert.equal(sparseRatio(100, 100), 0);
  assert.equal(sparseRatio(25, 100), 0.75);
});

test('shellQuote safely escapes single quotes', () => {
  assert.equal(shellQuote("/tmp/it's a test"), "'/tmp/it'\\''s a test'");
});

test('formatCsvCell neutralizes spreadsheet formula prefixes', () => {
  assert.equal(formatCsvCell('=CMD|calc'), "'=CMD|calc");
  assert.equal(formatCsvCell('a,b'), '"a,b"');
});

test('computeSquarifiedTreemap covers full area and caps bucket count', () => {
  const items = Array.from({ length: 60 }, (_, idx) => ({
    item: sampleNode(`item-${idx}`, `/tmp/item-${idx}`, (idx + 1) * 100),
    value: (idx + 1) * 100,
  }));
  const rects = computeSquarifiedTreemap(items, 800, 400, '/tmp', 20);
  assert.equal(rects.length, 20);
  const totalArea = rects.reduce((acc, r) => acc + r.w * r.h, 0);
  assert.ok(Math.abs(totalArea - 800 * 400) < 1.0);
});

test('computeIcicleLayout generates hierarchy levels', () => {
  const root = sampleNode('root', '/tmp', 100, [
    sampleNode('a', '/tmp/a', 70, [sampleNode('a1', '/tmp/a/a1', 70)]),
    sampleNode('b', '/tmp/b', 30),
  ]);
  const rects = computeIcicleLayout(root, 500, 250, 'alloc', 2, 4);
  assert.ok(rects.length >= 4);
  assert.equal(rects[0].depth, 0);
});

test('PrivacyRedactor masks home dir, sensitive subtrees, and credentials deterministically', () => {
  const redactor = new PrivacyRedactor({
    homeDir: '/home/alice',
    username: 'alice',
    hostname: 'workstation-x',
    extraPatterns: ['secret_project'],
  });
  const first = redactor.redactString('/home/alice/.ssh/id_ed25519');
  const second = redactor.redactString('/home/alice/.ssh/id_ed25519');
  assert.equal(first, second);
  assert.ok(!first.includes('alice'));
  assert.ok(!first.includes('id_ed25519'));
  assert.equal(redactor.isSensitivePath('/home/alice/.env.local'), true);
  assert.equal(redactor.isSensitivePath('/home/alice/docs/notes.txt'), false);
  assert.ok(!redactor.redactString('host=workstation-x secret_project').includes('workstation-x'));
});

test('snapshot store rejects path traversal and computes exact deltas', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dxr-snap-test-'));
  try {
    assert.equal(resolveSafeSnapshotPath(tmpDir, '../evil.json'), null);
    assert.equal(resolveSafeSnapshotPath(tmpDir, 'sub/evil.json'), null);
    assert.ok(resolveSafeSnapshotPath(tmpDir, 'snap-20260101.json'));

    const mockBase = {
      generated_at: 1700000000,
      root_path: '/data',
      bytes_scanned: 1000,
      files_scanned: 2,
      root_mount: { mount: '/', device: '/dev/sda1', fstype: 'ext4', total: 10000, used: 3000, avail: 7000, reserved: 0 },
      top_dirs_map: { '/data': 1000, '/data/a': 600 },
      signals: [{ label: 'Cache', path: '/data/cache', category: 'System', alloc: 400, app: 400, files: 1, recent_7d: null, unreadable: 0, hardlinks_saved: 0, cmd: 'du', source: 'scan' as const }],
    };

    const s1 = saveSnapshot(tmpDir, mockBase as never, 'baseline');
    const s2 = saveSnapshot(tmpDir, {
      ...mockBase,
      generated_at: 1700003600,
      bytes_scanned: 1500,
      root_mount: { ...mockBase.root_mount, used: 3500 },
      top_dirs_map: { '/data': 1500, '/data/a': 1100 },
      signals: [{ ...mockBase.signals[0], alloc: 900 }],
    } as never, 'after');

    const diff = computeDiff(s1, s2);
    assert.equal(diff.scanned_delta, 500);
    assert.equal(diff.used_delta, 500);
    assert.equal(diff.dirs[0].delta, 500);
    assert.equal(deleteSnapshot(tmpDir, s1.id), true);
    assert.equal(deleteSnapshot(tmpDir, s2.id), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
