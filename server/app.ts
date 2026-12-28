import fs from 'node:fs';
import path from 'node:path';
import express, { Express, Request, Response } from 'express';
import { LABS_CATALOG } from '../shared/labs-catalog';
import { HttpMethod, LabId } from '../shared/types';
import { PwnAcademyEngine } from './sandbox-engine';

export interface CreateAcademyAppOptions {
  engine: PwnAcademyEngine;
  staticDistDir?: string;
}

const VALID_LAB_IDS = new Set<string>(LABS_CATALOG.map((l) => l.id));

export function createPwnAcademyApp(options: CreateAcademyAppOptions): Express {
  const { engine, staticDistDir } = options;
  const app = express();
  app.disable('x-powered-by');

  // Parse raw text for XML/arbitrary bodies on /api/target/*, and JSON on /api/academy/* & /api/repeater/*
  app.use('/api/target', express.text({ type: '*/*', limit: '512kb' }));
  app.use(express.json({ limit: '512kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  app.get('/api/academy/status', (_req: Request, res: Response) => {
    res.json(engine.getStatus());
  });

  app.get('/api/academy/labs', (_req: Request, res: Response) => {
    res.json(LABS_CATALOG);
  });

  app.post('/api/academy/labs/:labId/mode', (req: Request, res: Response) => {
    const labId = req.params.labId;
    if (!VALID_LAB_IDS.has(labId)) {
      res.status(404).json({ error: 'Unknown lab ID' });
      return;
    }
    const patched = Boolean(req.body?.patched);
    const updated = engine.setLabPatched(labId as LabId, patched);
    res.json(updated);
  });

  app.post('/api/academy/flags/submit', (req: Request, res: Response) => {
    const flag = String(req.body?.flag ?? '');
    const result = engine.verifySubmittedFlag(flag);
    if (!result.valid) {
      res.status(400).json({ valid: false, error: 'Flag not recognized. Keep probing!' });
      return;
    }
    res.json(result);
  });

  app.post('/api/academy/reset', (req: Request, res: Response) => {
    const resetProgress = Boolean(req.body?.resetProgress);
    res.json(engine.resetSandbox(resetProgress));
  });

  // Built-in HTTP Repeater proxy endpoint (allows sending custom Cookie, X-Forwarded-For, Authorization, XML, etc.)
  app.post('/api/repeater/send', (req: Request, res: Response) => {
    const method = (String(req.body?.method || 'GET').toUpperCase() as HttpMethod);
    const reqPath = String(req.body?.path || '/api/target/misconfig/status');
    const headers =
      req.body?.headers && typeof req.body.headers === 'object'
        ? (req.body.headers as Record<string, string>)
        : {};
    const body = typeof req.body?.body === 'string' ? req.body.body : '';

    const sim = engine.executeTargetRequest({
      method,
      path: reqPath,
      headers,
      body,
    });
    res.json(sim);
  });

  // Direct HTTP endpoints for real external Burp Suite, Caido, sqlmap, and curl testing!
  app.all('/api/target/*', (req: Request, res: Response) => {
    const flatHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) flatHeaders[k] = v.join('; ');
      else if (typeof v === 'string') flatHeaders[k] = v;
    }

    const sim = engine.executeTargetRequest({
      method: req.method.toUpperCase() as HttpMethod,
      path: req.originalUrl,
      headers: flatHeaders,
      body: typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? ''),
    });

    for (const [hk, hv] of Object.entries(sim.headers)) {
      res.setHeader(hk, hv);
    }
    if (sim.capturedFlag) {
      res.setHeader('x-pwnacademy-flag-captured', sim.capturedFlag);
    }
    res.status(sim.status).send(sim.body);
  });

  if (staticDistDir && fs.existsSync(staticDistDir)) {
    app.use(express.static(staticDistDir));
    app.get('*', (req: Request, res: Response, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(staticDistDir, 'index.html'));
    });
  }

  return app;
}
