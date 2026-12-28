import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type Request, type Response, type NextFunction } from 'express';
import {
  DEFAULT_ARTIFACT_DIR_NAMES,
  getEnvReference,
  isPathWithinAllowedRoots,
  loadLocalUserConfig,
  type AppConfig,
} from './config.ts';
import { initializeLocalConfig, lookupPackageOwner } from './discovery.ts';
import { DuplicateScanner } from './duplicates.ts';
import { PrivacyRedactor } from './redactor.ts';
import { ScannerState } from './scanner.ts';
import { computeDiff, deleteSnapshot, listSnapshots, loadSnapshot, saveSnapshot } from './snapshots.ts';

function safeTimingEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function shouldRedact(req: Request, cfg: AppConfig): boolean {
  const q = req.query.redact;
  if (q === '1' || q === 'true') return true;
  if (q === '0' || q === 'false') return false;
  const header = req.header('x-disk-xray-redact');
  if (header === '1' || header === 'true') return true;
  if (header === '0' || header === 'false') return false;
  return cfg.redactDefault;
}

function parseOriginMatch(req: Request): boolean {
  const origin = req.header('origin');
  if (!origin) return true;
  try {
    const parsed = new URL(origin);
    const originHost = parsed.host.toLowerCase();
    const originHostname = parsed.hostname.toLowerCase();

    const candidates = new Set<string>();
    const addHost = (raw?: string) => {
      const value = raw?.split(',')[0]?.trim().toLowerCase();
      if (!value) return;
      candidates.add(value);
      candidates.add(value.split(':')[0]);
    };

    addHost(req.header('x-forwarded-host'));
    addHost(req.header('host'));

    const appUrl = process.env.APP_URL?.trim();
    if (appUrl) {
      try {
        addHost(new URL(appUrl).host);
      } catch {
        // ignore malformed APP_URL
      }
    }

    if (candidates.size === 0) return true;
    if (candidates.has(originHost) || candidates.has(originHostname)) return true;

    // Behind reverse proxies that rewrite Host to loopback without forwarding X-Forwarded-Host,
    // allow browser same-origin fetches explicitly tagged by Fetch Metadata.
    const secFetchSite = req.header('sec-fetch-site')?.toLowerCase();
    const hostHeader = (req.header('host') || '').toLowerCase().split(':')[0];
    const isLoopbackTarget = hostHeader === '127.0.0.1' || hostHeader === 'localhost' || hostHeader === '::1';
    if (secFetchSite === 'same-origin' && isLoopbackTarget) return true;

    return false;
  } catch {
    return false;
  }
}

export function createApiRouter(cfg: AppConfig, scanner: ScannerState): express.Router {
  const router = express.Router();
  const duplicates = new DuplicateScanner();

  const createRedactor = () =>
    new PrivacyRedactor({
      homeDir: cfg.userHome,
      extraPatterns: cfg.localConfig.redaction_patterns,
    });

  // Security headers + cache prevention on all API responses
  router.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Optional reverse proxy mode to standalone Python backend daemon
  if (cfg.backendUrl) {
    let proxyBase: URL | null = null;
    try {
      const candidate = new URL(cfg.backendUrl);
      if (candidate.protocol === 'http:' || candidate.protocol === 'https:') {
        proxyBase = candidate;
      }
    } catch {
      proxyBase = null;
    }
    if (proxyBase) {
      router.use(async (req: Request, res: Response) => {
        try {
          const targetUrl = new URL(req.originalUrl, proxyBase);
          const headers: Record<string, string> = {};
          const contentType = req.header('content-type');
          if (contentType) headers['Content-Type'] = contentType;
          const auth = req.header('authorization');
          if (auth) headers['Authorization'] = auth;
          const redactHdr = req.header('x-disk-xray-redact');
          if (redactHdr) headers['X-Disk-Xray-Redact'] = redactHdr;
          const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
          const upstream = await fetch(targetUrl.toString(), {
            method: req.method,
            headers,
            body: hasBody ? JSON.stringify(req.body ?? {}) : undefined,
          });
          res.status(upstream.status);
          const ct = upstream.headers.get('content-type');
          if (ct) res.setHeader('Content-Type', ct);
          const text = await upstream.text();
          res.send(text);
        } catch (err) {
          res.status(502).json({
            error: `Python backend unreachable: ${err instanceof Error ? err.message : 'connection failed'}`,
          });
        }
      });
      return router;
    }
  }

  // Optional Bearer token check
  router.use((req: Request, res: Response, next: NextFunction) => {
    if (!cfg.authToken) return next();
    const authHeader = req.header('authorization') ?? '';
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match || !safeTimingEqual(match[1].trim(), cfg.authToken)) {
      res.status(401).json({ error: 'Unauthorized: valid Bearer token required' });
      return;
    }
    next();
  });

  // Origin check for state-changing methods
  router.use((req: Request, res: Response, next: NextFunction) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !parseOriginMatch(req)) {
      res.status(403).json({ error: 'Forbidden cross-origin request' });
      return;
    }
    next();
  });

  router.get('/status', (req: Request, res: Response) => {
    const redactor = createRedactor();
    const snap = { ...scanner.progress };
    if (shouldRedact(req, cfg)) {
      snap.root_path = redactor.redactString(snap.root_path);
      snap.current_path = redactor.redactString(snap.current_path);
    }
    res.json(snap);
  });

  router.get('/data', (req: Request, res: Response) => {
    if (!scanner.data) {
      res.status(404).json({ error: 'No scan data yet' });
      return;
    }
    const redact = shouldRedact(req, cfg);
    if (!redact) {
      res.json(scanner.data);
      return;
    }
    const redactor = createRedactor();
    const cloned = redactor.redactDeep(scanner.data);
    cloned.redaction_active = true;
    cloned.redaction_rules_count = redactor.ruleCount;
    res.json(cloned);
  });

  router.get('/listdir', async (req: Request, res: Response) => {
    const target = String(req.query.path ?? '').trim();
    if (!target || !path.isAbsolute(target)) {
      res.status(400).json({ error: 'Absolute path required' });
      return;
    }
    if (!isPathWithinAllowedRoots(target, cfg.allowedRoots)) {
      res.status(403).json({ error: 'Path is outside configured DISK_XRAY_ALLOWED_ROOTS' });
      return;
    }
    const limitRaw = Number.parseInt(String(req.query.limit ?? '500'), 10);
    const limit = Number.isFinite(limitRaw) ? Math.max(10, Math.min(2000, limitRaw)) : 500;
    const result = await scanner.liveListDir(target, limit);
    if ('error' in result) {
      res.status(400).json(result);
      return;
    }
    if (shouldRedact(req, cfg)) {
      res.json(createRedactor().redactDeep(result));
      return;
    }
    res.json(result);
  });

  router.get('/expand', async (req: Request, res: Response) => {
    const target = String(req.query.path ?? '').trim();
    if (!target || !path.isAbsolute(target)) {
      res.status(400).json({ error: 'Absolute path required' });
      return;
    }
    if (!isPathWithinAllowedRoots(target, cfg.allowedRoots)) {
      res.status(403).json({ error: 'Path is outside configured DISK_XRAY_ALLOWED_ROOTS' });
      return;
    }
    const result = await scanner.liveListDir(target, 2000);
    if ('error' in result) {
      res.status(400).json(result);
      return;
    }
    res.json(shouldRedact(req, cfg) ? createRedactor().redactDeep(result) : result);
  });

  router.get('/subtree', (req: Request, res: Response) => {
    if (!scanner.data) {
      res.status(404).json({ error: 'No scan data yet' });
      return;
    }
    const rootFilter = String(req.query.path ?? scanner.data.root_path).trim();
    const search = String(req.query.q ?? '').trim();
    const useRegex = req.query.regex === '1' || req.query.regex === 'true';
    const extFilter = String(req.query.ext ?? '').trim().toLowerCase();
    const minBytes = Number.parseInt(String(req.query.min_bytes ?? '0'), 10) || 0;
    const sparseOnly = req.query.sparse === '1' || req.query.sparse === 'true';
    const hiddenOnly = req.query.hidden === '1' || req.query.hidden === 'true';
    const hardlinkOnly = req.query.hardlinked === '1' || req.query.hardlinked === 'true';
    const limit = Math.max(10, Math.min(1000, Number.parseInt(String(req.query.limit ?? '300'), 10) || 300));

    let rx: RegExp | null = null;
    if (search && useRegex) {
      try {
        rx = new RegExp(search, 'i');
      } catch {
        res.status(400).json({ error: 'Invalid regular expression' });
        return;
      }
    }
    const lowerSearch = search.toLowerCase();
    const normalizedRoot = rootFilter.endsWith(path.sep) ? rootFilter : `${rootFilter}${path.sep}`;

    const matched = scanner.flatFiles.filter((f) => {
      if (rootFilter !== scanner.data!.root_path && f.path !== rootFilter && !f.path.startsWith(normalizedRoot)) {
        return false;
      }
      if (minBytes > 0 && f.alloc < minBytes && f.app < minBytes) return false;
      if (extFilter && (f.ext ?? '').toLowerCase() !== extFilter) return false;
      if (sparseOnly && (f.sparse_delta ?? 0) <= 65536) return false;
      if (hiddenOnly && !f.hidden) return false;
      if (hardlinkOnly && (f.nlink ?? 1) <= 1) return false;
      if (search) {
        if (rx) {
          if (!rx.test(f.path)) return false;
        } else if (!f.path.toLowerCase().includes(lowerSearch)) {
          return false;
        }
      }
      return true;
    });

    const slice = matched.slice(0, limit);
    const out = {
      root_path: rootFilter,
      total_matched: matched.length,
      truncated: matched.length > limit,
      items: slice,
    };
    res.json(shouldRedact(req, cfg) ? createRedactor().redactDeep(out) : out);
  });

  router.get('/signals', (req: Request, res: Response) => {
    if (!scanner.data) {
      res.status(404).json({ error: 'No scan data yet' });
      return;
    }
    const data = { signals: scanner.data.signals, artifacts: scanner.data.artifacts, host: scanner.data.host };
    res.json(shouldRedact(req, cfg) ? createRedactor().redactDeep(data) : data);
  });

  router.get('/hygiene', (req: Request, res: Response) => {
    if (!scanner.data) {
      res.status(404).json({ error: 'No scan data yet' });
      return;
    }
    const data = {
      broken_symlinks: scanner.data.broken_symlinks,
      broken_symlinks_count: scanner.data.broken_symlinks_count,
      empty_dirs: scanner.data.empty_dirs,
      empty_dirs_count: scanner.data.empty_dirs_count,
      top_sparse_files: scanner.data.top_sparse_files,
      sparse_files_count: scanner.data.sparse_files_count,
      sparse_apparent_extra: scanner.data.sparse_apparent_extra,
    };
    res.json(shouldRedact(req, cfg) ? createRedactor().redactDeep(data) : data);
  });

  router.get('/duplicates', (req: Request, res: Response) => {
    const out = shouldRedact(req, cfg) ? createRedactor().redactDeep(duplicates.status) : duplicates.status;
    res.json(out);
  });

  router.post('/duplicates/start', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const target = String(body.path ?? scanner.data?.root_path ?? cfg.defaultPath).trim();
    if (!target || !fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
      res.status(400).json({ error: 'Valid directory path required' });
      return;
    }
    if (!isPathWithinAllowedRoots(target, cfg.allowedRoots)) {
      res.status(403).json({ error: 'Path is outside configured DISK_XRAY_ALLOWED_ROOTS' });
      return;
    }
    const minBytes = Number.parseInt(String(body.min_bytes ?? String(1024 * 1024)), 10) || 1024 * 1024;
    duplicates.start(target, minBytes, createRedactor(), scanner.crossFs);
    res.json({ ok: true });
  });

  router.post('/duplicates/cancel', (_req: Request, res: Response) => {
    duplicates.cancel();
    res.json({ ok: true });
  });

  router.get('/package-owner', async (req: Request, res: Response) => {
    const target = String(req.query.path ?? '').trim();
    if (!target || !path.isAbsolute(target)) {
      res.status(400).json({ error: 'Absolute path required' });
      return;
    }
    if (!isPathWithinAllowedRoots(target, cfg.allowedRoots)) {
      res.status(403).json({ error: 'Path is outside configured DISK_XRAY_ALLOWED_ROOTS' });
      return;
    }
    const info = await lookupPackageOwner(target);
    res.json(shouldRedact(req, cfg) ? createRedactor().redactDeep(info) : info);
  });

  router.get('/snapshots', (req: Request, res: Response) => {
    const list = listSnapshots(cfg.stateDir);
    res.json(shouldRedact(req, cfg) ? createRedactor().redactDeep(list) : list);
  });

  router.post('/snapshot', (req: Request, res: Response) => {
    if (!scanner.data) {
      res.status(400).json({ error: 'Wait for the initial scan to complete before saving a snapshot' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    const label = typeof body.label === 'string' ? body.label.slice(0, 80) : '';
    try {
      const snap = saveSnapshot(cfg.stateDir, scanner.data, label);
      res.json({ ok: true, id: snap.id, label: snap.label });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to save snapshot' });
    }
  });

  router.delete('/snapshot/:id', (req: Request, res: Response) => {
    const snapId = String(req.params.id ?? '');
    const removed = deleteSnapshot(cfg.stateDir, snapId);
    if (!removed) {
      res.status(404).json({ error: 'Snapshot not found or invalid ID' });
      return;
    }
    res.json({ ok: true });
  });

  router.get('/diff', (req: Request, res: Response) => {
    const a = String(req.query.a ?? '');
    const b = String(req.query.b ?? '');
    const sa = loadSnapshot(cfg.stateDir, a, scanner.data);
    const sb = loadSnapshot(cfg.stateDir, b, scanner.data);
    if (!sa || !sb) {
      res.status(404).json({ error: 'Snapshot not found' });
      return;
    }
    const diff = computeDiff(sa, sb);
    res.json(shouldRedact(req, cfg) ? createRedactor().redactDeep(diff) : diff);
  });

  router.get('/config', (req: Request, res: Response) => {
    const redactor = createRedactor();
    const { config: refreshed, exists } = loadLocalUserConfig(cfg.configPath);
    cfg.localConfig = refreshed;
    cfg.configExists = exists;
    const info = {
      backend: 'express',
      auth_required: Boolean(cfg.authToken),
      allow_open: cfg.allowOpen,
      is_root_user: cfg.isRootUser,
      default_path: shouldRedact(req, cfg) ? redactor.redactString(cfg.defaultPath) : cfg.defaultPath,
      allowed_roots: shouldRedact(req, cfg) ? cfg.allowedRoots.map((r) => redactor.redactString(r)) : cfg.allowedRoots,
      state_dir: shouldRedact(req, cfg) ? redactor.redactString(cfg.stateDir) : cfg.stateDir,
      config_path: shouldRedact(req, cfg) ? redactor.redactString(cfg.configPath) : cfg.configPath,
      config_exists: exists,
      max_depth: scanner.maxDepth,
      cross_fs: scanner.crossFs,
      redact_default: cfg.redactDefault,
      proxy_active: Boolean(cfg.backendUrl),
      redaction_patterns: redactor.patternSummary,
      artifact_dir_names: refreshed.artifact_dir_names ?? DEFAULT_ARTIFACT_DIR_NAMES,
      ignore_globs: refreshed.ignore_globs ?? [],
      custom_signals: refreshed.custom_signals ?? [],
      env_keys_reference: getEnvReference(cfg),
    };
    res.json(info);
  });

  router.post('/config/init', (_req: Request, res: Response) => {
    try {
      const result = initializeLocalConfig(cfg);
      const reloaded = loadLocalUserConfig(cfg.configPath);
      cfg.localConfig = reloaded.config;
      cfg.configExists = reloaded.exists;
      res.json(result);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to initialize config' });
    }
  });

  router.get('/export', (req: Request, res: Response) => {
    if (!scanner.data) {
      res.status(404).json({ error: 'No scan data yet' });
      return;
    }
    const redactor = createRedactor();
    const out = shouldRedact(req, cfg) ? redactor.redactDeep(scanner.data) : scanner.data;
    const filename = `disk-xray-${new Date().toISOString().slice(0, 10)}${shouldRedact(req, cfg) ? '-redacted' : ''}.json`;
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(JSON.stringify(out, null, 2));
  });

  router.post('/rescan', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const rawTarget = String(body.path ?? scanner.data?.root_path ?? cfg.defaultPath).trim();
    if (!rawTarget) {
      res.status(400).json({ error: 'Target directory path required' });
      return;
    }
    const resolved = path.resolve(rawTarget);
    if (!isPathWithinAllowedRoots(resolved, cfg.allowedRoots)) {
      res.status(403).json({ error: 'Path is outside configured DISK_XRAY_ALLOWED_ROOTS' });
      return;
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
      res.status(400).json({ error: `Invalid directory: ${rawTarget}` });
      return;
    }
    const crossFs = body.cross_fs !== undefined ? Boolean(body.cross_fs) : scanner.crossFs;
    const maxDepth = body.max_depth !== undefined ? Number(body.max_depth) : scanner.maxDepth;
    scanner.startScan(resolved, { crossFs, maxDepth });
    res.json({ ok: true });
  });

  router.post('/cancel', (_req: Request, res: Response) => {
    scanner.cancelScan();
    res.json({ ok: true });
  });

  router.post('/open', (req: Request, res: Response) => {
    if (!cfg.allowOpen || cfg.isRootUser) {
      res.status(403).json({ error: 'File manager launch is disabled (root mode or DISK_XRAY_ALLOW_OPEN=false)' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    const target = String(body.path ?? '').trim();
    if (!target || !path.isAbsolute(target) || !fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
      res.status(400).json({ error: 'Valid absolute directory path required' });
      return;
    }
    if (!isPathWithinAllowedRoots(target, cfg.allowedRoots)) {
      res.status(403).json({ error: 'Path is outside configured DISK_XRAY_ALLOWED_ROOTS' });
      return;
    }
    try {
      const child = spawn('xdg-open', [target], { detached: true, stdio: 'ignore' });
      child.unref();
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to launch file manager' });
    }
  });

  return router;
}
