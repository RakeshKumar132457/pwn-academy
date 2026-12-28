import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createPwnAcademyApp } from '../server/app';
import { LAB_FLAGS, PwnAcademyEngine } from '../server/sandbox-engine';
import {
  decodeJwtParts,
  ipv4ToRepresentations,
  signJwtToken,
} from '../shared/crypto-codec';
import { LABS_CATALOG } from '../shared/labs-catalog';

describe('Crypto & SSRF Codec Utilities', () => {
  it('signs and decodes HS256 and alg:none JWTs deterministically', () => {
    const hs = signJwtToken({ alg: 'HS256', typ: 'JWT' }, { sub: 'rakesh', role: 'admin' }, 'secret123');
    const decodedHs = decodeJwtParts(hs);
    expect(decodedHs?.header.alg).toBe('HS256');
    expect(decodedHs?.payload.role).toBe('admin');
    expect(decodedHs?.signature.length).toBeGreaterThan(10);

    const noneTok = signJwtToken({ alg: 'none', typ: 'JWT' }, { sub: 'rakesh', role: 'admin' }, '');
    expect(noneTok.endsWith('.')).toBe(true);
    expect(decodeJwtParts(noneTok)?.header.alg).toBe('none');
  });

  it('converts 169.254.169.254 into exact hex (0xa9fea9fe) and decimal IPv4 forms', () => {
    expect(ipv4ToRepresentations('169.254.169.254')).toEqual({
      dotted: '169.254.169.254',
      hex: '0xa9fea9fe',
      decimal: '2852039166',
    });
  });
});

describe('PwnAcademy 10-Lab Exploit & Patch Verification Suite', () => {
  let engine: PwnAcademyEngine;

  beforeEach(() => {
    engine = new PwnAcademyEngine({ stateDbPath: ':memory:' });
  });

  afterEach(() => {
    engine.close();
  });

  for (const lab of LABS_CATALOG) {
    it(`Lab #${lab.order} (${lab.id}): baseline hides flag, exploit captures flag in Vulnerable Mode, and Patched Mode blocks exploit`, async () => {
      const app = createPwnAcademyApp({ engine });

      // 1. Baseline request must NOT expose any flag
      const baseRes = await request(app)
        .post('/api/repeater/send')
        .send(lab.baselineRequest)
        .expect(200);
      expect(baseRes.body.capturedFlag).toBeNull();

      // 2. Exploit request in Vulnerable Mode MUST capture the lab's exact CTF flag and auto-solve
      const expRes = await request(app)
        .post('/api/repeater/send')
        .send(lab.exploitRequest)
        .expect(200);
      expect(expRes.body.capturedFlag).toBe(LAB_FLAGS[lab.id]);
      expect(expRes.body.labAutoSolved).toBe(lab.id);

      const statusAfterSolve = await request(app).get('/api/academy/status').expect(200);
      const solvedEntry = statusAfterSolve.body.labs.find(
        (l: { labId: string }) => l.labId === lab.id
      );
      expect(solvedEntry.solved).toBe(true);

      // 3. Flip live endpoint into PATCHED mode and verify the exact same exploit is blocked!
      await request(app)
        .post(`/api/academy/labs/${lab.id}/mode`)
        .send({ patched: true })
        .expect(200);

      const patchedRes = await request(app)
        .post('/api/repeater/send')
        .send(lab.exploitRequest)
        .expect(200);
      expect(patchedRes.body.capturedFlag).toBeNull();
    });
  }

  it('supports direct external Burp Suite / curl requests against /api/target/*', async () => {
    const app = createPwnAcademyApp({ engine });

    const directIdor = await request(app)
      .get('/api/target/idor/invoices/1001')
      .set('X-Session-User', 'rakesh')
      .expect(200);

    expect(directIdor.headers['x-pwnacademy-flag-captured']).toBe(LAB_FLAGS['idor-billing']);
    expect(directIdor.text).toContain(LAB_FLAGS['idor-billing']);
  });
});
