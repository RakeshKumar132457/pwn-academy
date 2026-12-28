import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPwnAcademyApp } from './app';
import { PwnAcademyEngine } from './sandbox-engine';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const PORT = Number(process.env.PORT || 3000);
// Intentionally bind to 127.0.0.1 by default so vulnerable training endpoints stay local-only unless explicitly overridden in Docker
const HOST = process.env.HOST || '127.0.0.1';
const STATE_DB_PATH = path.resolve(
  process.env.ACADEMY_DB_PATH || path.join(rootDir, 'data', 'pwnacademy.sqlite')
);
const DIST_DIR = path.join(rootDir, 'dist');

const engine = new PwnAcademyEngine({
  stateDbPath: STATE_DB_PATH,
  bindHost: `${HOST}:${PORT}`,
});

const app = createPwnAcademyApp({
  engine,
  staticDistDir: DIST_DIR,
});

const server = app.listen(PORT, HOST, () => {
  console.log(`[PwnAcademy] Cyber Range listening on http://${HOST}:${PORT}`);
  console.log(
    `[PwnAcademy] Direct Burp Suite / curl target endpoints ready under http://${HOST}:${PORT}/api/target/*`
  );
});

const shutdown = (): void => {
  server.close(() => {
    engine.close();
    process.exit(0);
  });
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
