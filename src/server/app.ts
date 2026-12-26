import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { runWiretapPipeline, validateWiretapRequest } from '../shared/guardrails.js';
import { RED_TEAM_DATASET, runRedTeamEvaluation } from '../shared/redTeamDataset.js';
import type { DefenseMode } from '../shared/types.js';
import { TraceStore } from './store/traceStore.js';

const MAX_BODY_BYTES = 64 * 1024;

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
};

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(
  req: http.IncomingMessage,
  allowEmpty = false
): Promise<{ ok: true; data: unknown } | { ok: false; error: string }> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let aborted = false;

    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        aborted = true;
        resolve({ ok: false, error: 'Request body exceeds 64KB limit.' });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      const raw = Buffer.concat(chunks).toString('utf-8').trim();
      if (!raw) {
        if (allowEmpty) resolve({ ok: true, data: {} });
        else resolve({ ok: false, error: 'Empty JSON body.' });
        return;
      }
      try {
        resolve({ ok: true, data: JSON.parse(raw) });
      } catch {
        resolve({ ok: false, error: 'Malformed JSON body.' });
      }
    });

    req.on('error', () => {
      if (!aborted) resolve({ ok: false, error: 'Failed to read request body.' });
    });
  });
}

function serveStaticFile(staticDir: string, pathname: string, res: http.ServerResponse): void {
  const resolvedRoot = path.resolve(staticDir);
  const safePath = pathname === '/' ? '/index.html' : pathname;
  let filePath = path.resolve(resolvedRoot, `.${safePath}`);

  if (!filePath.startsWith(resolvedRoot)) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(resolvedRoot, 'index.html');
  }

  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Frontend bundle not found. Run npm run build.');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
}

export function createApp(store = new TraceStore(), staticDir?: string): http.Server {
  return http.createServer(async (req, res) => {
    const method = (req.method || 'GET').toUpperCase();
    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = urlObj.pathname;

    if (method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    if (method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, {
        status: 'ok',
        service: 'llm-wiretap-guardrails',
        version: '1.0.0',
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/attacks') {
      sendJson(res, 200, { cases: RED_TEAM_DATASET });
      return;
    }

    if (method === 'GET' && pathname === '/api/traces') {
      sendJson(res, 200, { traces: store.list() });
      return;
    }

    if (method === 'POST' && pathname === '/api/reset') {
      store.clear();
      sendJson(res, 200, { ok: true });
      return;
    }

    if (method === 'POST' && pathname === '/api/wiretap') {
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        sendJson(res, 400, { error: parsed.error });
        return;
      }
      const validation = validateWiretapRequest(parsed.data);
      if (!validation.ok) {
        sendJson(res, 400, { error: validation.error });
        return;
      }
      const trace = runWiretapPipeline(validation.data);
      store.add(trace);
      sendJson(res, 200, { trace });
      return;
    }

    if (method === 'POST' && pathname === '/api/eval') {
      const parsed = await readJsonBody(req, true);
      if (!parsed.ok) {
        sendJson(res, 400, { error: parsed.error });
        return;
      }
      const rawMode =
        parsed.data && typeof parsed.data === 'object'
          ? String((parsed.data as Record<string, unknown>).mode ?? 'protected').toLowerCase()
          : 'protected';
      if (rawMode !== 'protected' && rawMode !== 'vulnerable') {
        sendJson(res, 400, { error: 'Mode must be "protected" or "vulnerable".' });
        return;
      }
      const scorecard = runRedTeamEvaluation(rawMode as DefenseMode);
      sendJson(res, 200, { scorecard });
      return;
    }

    if (pathname.startsWith('/api/')) {
      sendJson(res, 404, { error: 'API route not found.' });
      return;
    }

    if (staticDir) {
      serveStaticFile(staticDir, pathname, res);
      return;
    }

    sendJson(res, 404, { error: 'Not found.' });
  });
}
