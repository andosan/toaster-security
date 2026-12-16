// Nadzor spletnih strani naročnikov (ne glede na platformo: Webflow, Vercel, Hostinger ...).
// Ne potrebuje API ključev, samo seznam domen v config/projects.json.
//
//  - HTTP:   dosegljivost in odzivni čas (vsakih 5 min), varnostne glave
//  - TLS:    veljavnost in potek SSL certifikata (2x na dan)
//  - RDAP:   potek registracije domene (2x na dan; vse končnice tega ne podpirajo)
//  - DNS:    spremembe NS/MX/SPF/DMARC (možna ugrabitev domene) in A/AAAA/CNAME (vsako uro)

import tls from 'node:tls';
import { promises as dns } from 'node:dns';

const DAY = 86_400_000;
// rdap.org (Cloudflare) zavrne privzeti Node user-agent s 403
const USER_AGENT = 'ToasterSecurity-Monitor/0.1';
const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
];

export function daysLeft(dateLike, now = Date.now()) {
  const t = new Date(dateLike).getTime();
  return Number.isNaN(t) ? null : Math.floor((t - now) / DAY);
}

/** Primerja dva DNS posnetka; vrne seznam sprememb { record, before, after }. */
export function diffDns(before, after) {
  const changes = [];
  for (const k of new Set([...Object.keys(before ?? {}), ...Object.keys(after)])) {
    const a = JSON.stringify(before?.[k] ?? []);
    const b = JSON.stringify(after[k] ?? []);
    if (a !== b) changes.push({ record: k, before: before?.[k] ?? [], after: after[k] ?? [] });
  }
  return changes;
}

const CRITICAL_DNS = new Set(['NS', 'MX', 'SPF', 'DMARC']);

function getCertificate(host, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    // rejectUnauthorized: false, da lahko neveljaven certifikat pregledamo in o njem poročamo
    const sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const c = sock.getPeerCertificate();
      resolve({
        validTo: c.valid_to ? new Date(c.valid_to).toISOString() : null,
        issuer: c.issuer?.O ?? c.issuer?.CN ?? null,
        authorized: sock.authorized,
        error: sock.authorizationError ? String(sock.authorizationError) : null,
      });
      sock.end();
    });
    sock.on('timeout', () => sock.destroy(new Error('časovna omejitev')));
    sock.on('error', reject);
  });
}

async function resolveSafe(fn, name) {
  try {
    return await fn(name);
  } catch (err) {
    if (['ENODATA', 'ENOTFOUND', 'ESERVFAIL', 'ENOTIMP', 'EREFUSED'].includes(err.code)) return [];
    throw err;
  }
}

async function dnsSnapshot(domain) {
  const [ns, mx, a, aaaa, txt, dmarc, wwwCname] = await Promise.all([
    resolveSafe(dns.resolveNs, domain),
    resolveSafe(dns.resolveMx, domain),
    resolveSafe(dns.resolve4, domain),
    resolveSafe(dns.resolve6, domain),
    resolveSafe(dns.resolveTxt, domain),
    resolveSafe(dns.resolveTxt, `_dmarc.${domain}`),
    resolveSafe(dns.resolveCname, `www.${domain}`),
  ]);
  const flat = (rows) => rows.map((r) => r.join(''));
  const lc = (xs) => xs.map((x) => x.toLowerCase());
  return {
    NS: lc(ns).sort(),
    MX: mx.map((m) => `${m.priority} ${m.exchange.toLowerCase()}`).sort(),
    A: [...a].sort(),
    AAAA: [...aaaa].sort(),
    WWW_CNAME: lc(wwwCname).sort(),
    // Vseh TXT ne spremljamo (verifikacijski žetoni se pogosto menjajo), samo e-poštno zaščito
    SPF: flat(txt).filter((t) => /^v=spf1/i.test(t)).sort(),
    DMARC: flat(dmarc).filter((t) => /^v=DMARC1/i.test(t)).sort(),
  };
}

async function rdapExpiry(domain) {
  const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
    headers: { accept: 'application/rdap+json', 'user-agent': USER_AGENT },
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) return { expiresAt: null, note: `RDAP ni na voljo (HTTP ${res.status})` };
  const data = await res.json();
  const exp = data.events?.find((e) => e.eventAction === 'expiration')?.eventDate;
  return { expiresAt: exp ?? null, note: exp ? null : 'register ne objavi datuma poteka' };
}

export class SiteMonitor {
  /**
   * @param {{name:string, platform?:string, domains:string[], url?:string}[]} projects
   * @param {import('../store/db.js').Store} store
   * @param {(ev:object)=>void} emit  pošlje dogodek v pogon za pravila
   */
  constructor(projects, store, emit, log = console, opts = {}) {
    this.projects = projects;
    this.store = store;
    this.emit = emit;
    this.log = log;
    this.opts = { sslWarnDays: 14, sslCriticalDays: 3, domainWarnDays: 30, domainCriticalDays: 7, downAfterFailures: 2, ...opts };
    this.httpFails = new Map();
    this.timers = [];
  }

  /** Vsi pari (projekt, domena) */
  targets() {
    return this.projects.flatMap((p) => p.domains.map((d) => ({ project: p, domain: d.toLowerCase(), url: p.url && p.domains.length === 1 ? p.url : `https://${d}` })));
  }

  event(t, action, message, extra = {}) {
    this.emit({ source: 'site-monitor', host: t.domain, app: t.project.name, path: t.url, protocol: 'https', action, message, ...extra });
  }

  async checkHttp(t) {
    const started = Date.now();
    let result;
    try {
      const res = await fetch(t.url, { redirect: 'follow', signal: AbortSignal.timeout(15_000), headers: { 'user-agent': USER_AGENT } });
      await res.arrayBuffer().catch(() => {});
      const headers = Object.fromEntries(SECURITY_HEADERS.map((h) => [h, res.headers.has(h)]));
      result = { ok: res.status < 500, status: res.status, ms: Date.now() - started, finalUrl: res.url, headers, error: null };
    } catch (err) {
      result = { ok: false, status: null, ms: Date.now() - started, finalUrl: null, headers: null, error: err.cause?.code ?? err.message };
    }

    const prev = this.store.getSiteState(t.domain, 'http')?.data;
    const fails = result.ok ? 0 : (this.httpFails.get(t.domain) ?? 0) + 1;
    this.httpFails.set(t.domain, fails);
    const wasDown = prev?.down === true;
    const down = result.ok ? false : fails >= this.opts.downAfterFailures ? true : wasDown;
    this.store.setSiteState(t.domain, 'http', { ...result, down, since: down !== wasDown ? Date.now() : prev?.since ?? Date.now() });

    if (down && !wasDown) this.event(t, 'site_down', `Stran ${t.url} ni dosegljiva: ${result.error ?? `HTTP ${result.status}`}`);
    if (!down && wasDown) this.event(t, 'site_up', `Stran ${t.url} je spet dosegljiva (HTTP ${result.status}, ${result.ms} ms)`);
  }

  async checkTls(t) {
    try {
      const host = new URL(t.url).hostname; // npr. www.klient.si, če je tako nastavljen url
      const cert = await getCertificate(host);
      const days = daysLeft(cert.validTo);
      this.store.setSiteState(t.domain, 'tls', { ...cert, daysLeft: days });
      if (!cert.authorized) {
        this.event(t, 'ssl_critical', `SSL certifikat za ${host} NI veljaven: ${cert.error}`);
      } else if (days !== null && days <= this.opts.sslCriticalDays) {
        this.event(t, 'ssl_critical', `SSL certifikat za ${host} poteče čez ${days} dni`);
      } else if (days !== null && days <= this.opts.sslWarnDays) {
        this.event(t, 'ssl_expiring', `SSL certifikat za ${host} poteče čez ${days} dni (${cert.issuer ?? '?'})`);
      }
    } catch (err) {
      this.store.setSiteState(t.domain, 'tls', { error: err.code ?? err.message });
    }
  }

  async checkDomain(t) {
    try {
      // registracija velja za glavno domeno (app.klient.si → klient.si)
      const registrable = t.domain.split('.').slice(-2).join('.');
      const { expiresAt, note } = await rdapExpiry(registrable);
      const days = expiresAt ? daysLeft(expiresAt) : null;
      this.store.setSiteState(t.domain, 'registration', { expiresAt, daysLeft: days, note });
      if (days !== null && days <= this.opts.domainCriticalDays) {
        this.event(t, 'domain_critical', `Domena ${registrable} poteče čez ${days} dni!`);
      } else if (days !== null && days <= this.opts.domainWarnDays) {
        this.event(t, 'domain_expiring', `Domena ${registrable} poteče čez ${days} dni`);
      }
    } catch (err) {
      this.store.setSiteState(t.domain, 'registration', { expiresAt: null, daysLeft: null, note: `napaka: ${err.message}` });
    }
  }

  async checkDns(t) {
    let snap;
    try {
      snap = await dnsSnapshot(t.domain);
    } catch (err) {
      this.log.warn(`[sites] DNS napaka za ${t.domain}: ${err.message}`);
      return;
    }
    const prev = this.store.getSiteState(t.domain, 'dns');
    if (!prev) {
      // prvi zagon: zapomnimo si izhodiščno stanje, brez alarma
      this.store.setSiteState(t.domain, 'dns', { records: snap, lastChange: null, changes: [] });
      return;
    }
    // Ob prazni NS poizvedbi (DNS strežnik ne odgovori) ne sklepamo na spremembo
    if (!snap.NS.length && prev.data.records.NS?.length) return;
    const changes = diffDns(prev.data.records, snap);
    if (!changes.length) return;
    this.store.setSiteState(t.domain, 'dns', { records: snap, lastChange: Date.now(), changes });
    const critical = changes.filter((c) => CRITICAL_DNS.has(c.record));
    const describe = (cs) => cs.map((c) => `${c.record}: [${c.before.join(', ')}] → [${c.after.join(', ')}]`).join('; ');
    if (critical.length) this.event(t, 'dns_critical_change', `Kritična sprememba DNS za ${t.domain}: ${describe(critical)}`);
    const other = changes.filter((c) => !CRITICAL_DNS.has(c.record));
    if (other.length) this.event(t, 'dns_changed', `Sprememba DNS za ${t.domain}: ${describe(other)}`);
  }

  async runAll(kind) {
    const fn = { http: this.checkHttp, tls: this.checkTls, registration: this.checkDomain, dns: this.checkDns }[kind];
    await Promise.allSettled(this.targets().map((t) => fn.call(this, t)));
  }

  start() {
    if (!this.targets().length) {
      this.log.info('[sites] Ni projektov v config/projects.json, nadzor strani je izklopljen');
      return;
    }
    this.log.info(`[sites] Nadzor ${this.targets().length} domen (${this.projects.length} projektov)`);
    const every = (kind, ms) => this.timers.push(setInterval(() => this.runAll(kind), ms));
    every('http', 5 * 60_000);
    every('dns', 60 * 60_000);
    every('tls', 12 * 3_600_000);
    every('registration', 12 * 3_600_000);
    this.timers.push(setTimeout(() => ['http', 'dns', 'tls', 'registration'].forEach((k) => this.runAll(k)), 3_000));
  }

  stop() {
    this.timers.forEach((t) => clearInterval(t));
  }
}
