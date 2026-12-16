import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { join, normalize, extname } from 'node:path';
import { createHash, timingSafeEqual } from 'node:crypto';
import { ROOT } from '../config.js';

const UI_DIR = join(ROOT, 'ui');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };

function safeEqual(a, b) {
  const ha = createHash('sha256').update(String(a)).digest();
  const hb = createHash('sha256').update(String(b)).digest();
  return timingSafeEqual(ha, hb);
}

function isLoopbackAddr(addr) {
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

function isAuthorized(req, token) {
  if (isLoopbackAddr(req.socket.remoteAddress)) return true; // lokalno na strežniku
  const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1];
  if (bearer && safeEqual(bearer, token)) return true;
  const cookie = /(?:^|;\s*)ts_token=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
  return Boolean(cookie && safeEqual(decodeURIComponent(cookie), token));
}

function isAllowedOrigin(origin, host) {
  try {
    const o = new URL(origin);
    return o.host === host || ['127.0.0.1', 'localhost'].includes(o.hostname);
  } catch {
    return false;
  }
}

function json(res, status, data) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(data));
}

function int(v, def, max) {
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) && n > 0 ? Math.min(n, max) : def;
}

async function readBody(req) {
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 10_000) throw new Error('prevelik zahtevek');
  }
  return body ? JSON.parse(body) : {};
}

/**
 * API + statični UI. Privzeto posluša samo na 127.0.0.1. Za dostop z drugih naprav
 * nastavi api.host = "0.0.0.0" in api.token (obvezno).
 */
export function startApi({ host, port }, { store, notifier, rules, config, projects = [], startedAt }, log = console) {
  const server = http.createServer(async (req, res) => {
    try {
      // Zaščita pred tem, da bi tuja spletna stran v brskalniku klicala naš API
      const origin = req.headers.origin;
      if (origin && !isAllowedOrigin(origin, req.headers.host)) return json(res, 403, { error: 'forbidden' });

      const url = new URL(req.url, `http://${req.headers.host}`);
      const p = url.pathname;

      // Prijava z žetonom: ?token=... nastavi piškotek in preusmeri na čisti URL
      if (config.api.token) {
        const qToken = url.searchParams.get('token');
        if (qToken !== null && p === '/') {
          if (!safeEqual(qToken, config.api.token)) return json(res, 401, { error: 'napačen žeton' });
          res.writeHead(302, {
            'set-cookie': `ts_token=${encodeURIComponent(qToken)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000`,
            location: '/',
          });
          return res.end();
        }
        if (!isAuthorized(req, config.api.token)) {
          if (p.startsWith('/api/')) return json(res, 401, { error: 'potrebna prijava' });
          res.writeHead(401, { 'content-type': 'text/html; charset=utf-8' });
          return res.end('<!DOCTYPE html><meta charset="utf-8"><body style="font-family:sans-serif;background:#0f1216;color:#e6e9ee;padding:40px">'
            + '<h2>🍞 Toaster Security</h2><p>Potrebna je prijava. Odpri aplikacijo Toaster Security ali dodaj <code>?token=…</code> k naslovu.</p></body>');
        }
      }

      if (p === '/api/summary' && req.method === 'GET') {
        return json(res, 200, {
          ...store.summary(Date.now() - 86_400_000),
          startedAt,
          now: Date.now(),
          silenceMinutes: config.alerts.silenceMinutes,
        });
      }
      if (p === '/api/alerts' && req.method === 'GET') {
        return json(res, 200, store.listAlerts({
          limit: int(url.searchParams.get('limit'), 100, 1000),
          unacked: url.searchParams.get('unacked') === '1',
        }));
      }
      const ack = /^\/api\/alerts\/(\d+)\/ack$/.exec(p);
      if (ack && req.method === 'POST') {
        const body = await readBody(req);
        const a = store.ackAlert(Number(ack[1]), typeof body.note === 'string' ? body.note.slice(0, 500) : null);
        if (!a) return json(res, 404, { error: 'ni najden' });
        notifier.broadcast('alert-ack', a);
        return json(res, 200, a);
      }
      if (p === '/api/events' && req.method === 'GET') {
        const q = url.searchParams;
        return json(res, 200, store.listEvents({
          limit: int(q.get('limit'), 200, 2000),
          action: q.get('action') || undefined,
          ip: q.get('ip') || undefined,
          user: q.get('user') || undefined,
          q: q.get('q') || undefined,
        }));
      }
      if (p === '/api/rules' && req.method === 'GET') return json(res, 200, rules);
      if (p === '/api/projects' && req.method === 'GET') {
        return json(res, 200, projects.map((pr) => ({
          name: pr.name,
          platform: pr.platform ?? null,
          domains: pr.domains.map((d) => ({ domain: d, ...store.siteStates(d.toLowerCase()) })),
        })));
      }
      if (p === '/api/users' && req.method === 'GET') return json(res, 200, config.users ?? []);
      if (p === '/api/users/activity' && req.method === 'GET') {
        return json(res, 200, store.userActivity(config.users ?? [], Date.now() - 86_400_000));
      }
      if (p === '/api/stream' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
        res.write(': ok\n\n');
        notifier.addClient(res);
        return;
      }
      if (p.startsWith('/api/')) return json(res, 404, { error: 'ni najdeno' });

      // statične datoteke UI
      const file = normalize(join(UI_DIR, p === '/' ? 'index.html' : p));
      if (!file.startsWith(UI_DIR)) return json(res, 403, { error: 'forbidden' });
      const data = await readFile(file).catch(() => null);
      if (!data) return json(res, 404, { error: 'ni najdeno' });
      res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream' });
      res.end(data);
    } catch (err) {
      log.error(`[api] ${err.message}`);
      if (!res.headersSent) json(res, 500, { error: 'napaka strežnika' });
    }
  });

  // SSE "heartbeat", da povezava ne zaspi
  const hb = setInterval(() => notifier.broadcast('ping', Date.now()), 25_000);
  server.on('close', () => clearInterval(hb));
  server.listen(port, host, () => log.info(`[api] Nadzorna plošča: http://${host}:${port}`));
  return server;
}
