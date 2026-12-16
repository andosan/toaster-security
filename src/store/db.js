import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

export class Store {
  constructor(dbPath) {
    if (dbPath !== ':memory:') mkdirSync(dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at INTEGER NOT NULL,
        ts TEXT, source TEXT, host TEXT, app TEXT,
        action TEXT, user TEXT, ip TEXT, ip_internal INTEGER,
        path TEXT, protocol TEXT, message TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at);
      CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
      CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);

      CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at INTEGER NOT NULL,
        rule_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        group_key TEXT,
        event_count INTEGER,
        details TEXT,
        acknowledged INTEGER NOT NULL DEFAULT 0,
        ack_at INTEGER,
        ack_note TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);

      CREATE TABLE IF NOT EXISTS site_state (
        domain TEXT NOT NULL,
        check_name TEXT NOT NULL,
        data TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (domain, check_name)
      );
    `);

    this.stmt = {
      insertEvent: this.db.prepare(`INSERT INTO events
        (received_at, ts, source, host, app, action, user, ip, ip_internal, path, protocol, message)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
      insertAlert: this.db.prepare(`INSERT INTO alerts
        (created_at, rule_id, severity, title, group_key, event_count, details)
        VALUES (?, ?, ?, ?, ?, ?, ?)`),
      ack: this.db.prepare(`UPDATE alerts SET acknowledged = 1, ack_at = ?, ack_note = ? WHERE id = ?`),
      getAlert: this.db.prepare(`SELECT * FROM alerts WHERE id = ?`),
      getSite: this.db.prepare(`SELECT data, updated_at FROM site_state WHERE domain = ? AND check_name = ?`),
      setSite: this.db.prepare(`INSERT INTO site_state (domain, check_name, data, updated_at) VALUES (?, ?, ?, ?)
        ON CONFLICT(domain, check_name) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`),
    };
  }

  insertEvent(e) {
    const r = this.stmt.insertEvent.run(
      e.receivedAt, e.ts, e.source, e.host, e.app, e.action, e.user, e.ip,
      e.ipInternal === null ? null : Number(e.ipInternal), e.path, e.protocol, e.message,
    );
    return Number(r.lastInsertRowid);
  }

  insertAlert(a) {
    const details = JSON.stringify({ sample: a.sample, eventIds: a.eventIds.slice(-200) });
    const r = this.stmt.insertAlert.run(
      a.createdAt, a.ruleId, a.severity, a.title, a.groupKey, a.eventCount, details,
    );
    return this.getAlert(Number(r.lastInsertRowid));
  }

  getAlert(id) {
    const row = this.stmt.getAlert.get(id);
    return row ? { ...row, details: JSON.parse(row.details ?? '{}') } : null;
  }

  ackAlert(id, note = null) {
    this.stmt.ack.run(Date.now(), note, id);
    return this.getAlert(id);
  }

  listAlerts({ limit = 100, unacked = false } = {}) {
    const where = unacked ? 'WHERE acknowledged = 0' : '';
    return this.db
      .prepare(`SELECT * FROM alerts ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(limit)
      .map((r) => ({ ...r, details: JSON.parse(r.details ?? '{}') }));
  }

  listEvents({ limit = 200, action, ip, user, q } = {}) {
    const cond = [];
    const args = [];
    if (action) { cond.push('action = ?'); args.push(action); }
    if (ip) { cond.push('ip = ?'); args.push(ip); }
    if (user) { cond.push('user = ?'); args.push(user); }
    if (q) { cond.push('(message LIKE ? OR path LIKE ?)'); args.push(`%${q}%`, `%${q}%`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    return this.db
      .prepare(`SELECT * FROM events ${where} ORDER BY id DESC LIMIT ?`)
      .all(...args, limit);
  }

  summary(sinceMs) {
    const one = (sql, ...a) => this.db.prepare(sql).get(...a);
    const all = (sql, ...a) => this.db.prepare(sql).all(...a);
    return {
      events24h: one(`SELECT COUNT(*) n FROM events WHERE received_at >= ?`, sinceMs).n,
      loginFails24h: one(
        `SELECT COUNT(*) n FROM events WHERE received_at >= ? AND action = 'login_fail'`, sinceMs).n,
      unackedAlerts: one(`SELECT COUNT(*) n FROM alerts WHERE acknowledged = 0`).n,
      alertsBySeverity24h: Object.fromEntries(
        all(`SELECT severity, COUNT(*) n FROM alerts WHERE created_at >= ? GROUP BY severity`, sinceMs)
          .map((r) => [r.severity, r.n])),
      externalIps24h: all(
        `SELECT ip, COUNT(*) n, MAX(received_at) last FROM events
         WHERE received_at >= ? AND ip_internal = 0 GROUP BY ip ORDER BY n DESC LIMIT 10`, sinceMs),
      topUsers24h: all(
        `SELECT user, COUNT(*) n FROM events WHERE received_at >= ? AND user IS NOT NULL
         GROUP BY user ORDER BY n DESC LIMIT 10`, sinceMs),
      lastEventAt: one(`SELECT MAX(received_at) t FROM events`).t,
    };
  }

  /** Pari uporabnik–IP vseh uspešnih prijav (za pravilo "nov IP"). */
  knownUserIps() {
    return this.db
      .prepare(`SELECT DISTINCT user, ip FROM events WHERE action = 'login_success' AND user IS NOT NULL AND ip IS NOT NULL`)
      .all();
  }

  /** Aktivnost posameznega uporabnika (za pregled dovoljenih uporabnikov in adminov). */
  userActivity(users, sinceMs) {
    const lastLogin = this.db.prepare(`SELECT received_at, ip, protocol FROM events
      WHERE action = 'login_success' AND lower(user) = ? ORDER BY id DESC LIMIT 1`);
    const counts = this.db.prepare(`SELECT
        SUM(action = 'login_success') logins,
        SUM(action = 'login_fail') fails,
        SUM(action LIKE 'file_%') fileOps,
        SUM(action = 'file_delete') deletes,
        COUNT(DISTINCT CASE WHEN action = 'login_success' THEN ip END) ips
      FROM events WHERE lower(user) = ? AND received_at >= ?`);
    return users.map((u) => {
      const name = u.name.toLowerCase();
      const l = lastLogin.get(name);
      const c = counts.get(name, sinceMs);
      return {
        name: u.name,
        role: u.role,
        lastLoginAt: l?.received_at ?? null,
        lastLoginIp: l?.ip ?? null,
        lastLoginVia: l?.protocol ?? null,
        logins24h: c.logins ?? 0,
        fails24h: c.fails ?? 0,
        fileOps24h: c.fileOps ?? 0,
        deletes24h: c.deletes ?? 0,
        distinctIps24h: c.ips ?? 0,
      };
    });
  }

  getSiteState(domain, check) {
    const r = this.stmt.getSite.get(domain, check);
    return r ? { data: JSON.parse(r.data), updatedAt: r.updated_at } : null;
  }

  setSiteState(domain, check, data) {
    this.stmt.setSite.run(domain, check, JSON.stringify(data), Date.now());
  }

  /** Vsa stanja za domeno: { http: {...}, tls: {...}, domain: {...}, dns: {...} } */
  siteStates(domain) {
    const rows = this.db.prepare(`SELECT check_name, data, updated_at FROM site_state WHERE domain = ?`).all(domain);
    return Object.fromEntries(rows.map((r) => [r.check_name, { ...JSON.parse(r.data), checkedAt: r.updated_at }]));
  }

  prune(retentionDays) {
    const cutoff = Date.now() - retentionDays * 86_400_000;
    return Number(this.db.prepare(`DELETE FROM events WHERE received_at < ?`).run(cutoff).changes);
  }

  close() {
    this.db.close();
  }
}
