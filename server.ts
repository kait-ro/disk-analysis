import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { loadConfig } from './server/config.ts';
import { createApiRouter } from './server/routes.ts';
import { ScannerState } from './server/scanner.ts';

async function startServer(): Promise<void> {
  const cfg = loadConfig();
  const app = express();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '128kb' }));

  const scanner = new ScannerState(cfg);
  app.use('/api', createApiRouter(cfg, scanner));

  // Kick off initial read-only scan unless proxying to a standalone Python daemon
  if (!cfg.backendUrl) {
    scanner.startScan(cfg.defaultPath, { maxDepth: cfg.maxDepth, crossFs: cfg.crossFs });
  }

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Bind to DISK_XRAY_HOST if explicitly set; otherwise let container/platform reach port 3000.
  const bindHost = process.env.DISK_XRAY_HOST ? cfg.host : '0.0.0.0';
  app.listen(cfg.port, bindHost, () => {
    if (cfg.logLevel !== 'silent') {
      console.log(`Disk X-Ray listening on http://${bindHost}:${cfg.port} (scan root: ${cfg.defaultPath})`);
    }
  });
}

void startServer();
