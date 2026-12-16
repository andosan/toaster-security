// Detekcijski pogon: preveri vsak dogodek proti pravilom iz config/rules.json.
//  - "match":     alarm ob vsakem dogodku, ki ustreza pogojem
//  - "threshold": alarm, ko se v oknu windowSeconds nabere `count` dogodkov (grupirano po groupBy)
// Za isto pravilo + isto skupino (npr. isti IP) velja cooldown, da ne spamamo.

export const SEVERITY_ORDER = { low: 1, medium: 2, high: 3, critical: 4 };

function parseHHMM(s) {
  const [h, m] = s.split(':').map(Number);
  return h * 60 + m;
}

export function isOffHours(ms, workHours) {
  const d = new Date(ms);
  if (!workHours.days.includes(d.getDay())) return true;
  const minutes = d.getHours() * 60 + d.getMinutes();
  return minutes < parseHHMM(workHours.start) || minutes >= parseHHMM(workHours.end);
}

function fill(template, vars) {
  return template.replace(/\{(\w+)\}/g, (_, k) => (vars[k] ?? '?').toString());
}

export class Engine {
  /**
   * @param {object[]} rules
   * @param {{workHours:object, alerts:{cooldownMinutes:number}}} config
   * @param {(alert:object)=>void} onAlert
   */
  constructor(rules, config, onAlert) {
    this.config = config;
    this.onAlert = onAlert;
    this.rules = rules.map((r) => ({
      ...r,
      pathRx: r.when?.pathRegex ? new RegExp(r.when.pathRegex, 'i') : null,
    }));
    this.userRoles = new Map((config.users ?? []).map((u) => [u.name.toLowerCase(), u.role]));
    this.userIps = new Map(); // user -> Set(IP-jev uspešnih prijav)
    this.windows = new Map(); // ruleId|group -> [{t, event}]
    this.lastFired = new Map(); // ruleId|group -> ms
  }

  matches(rule, ev) {
    const w = rule.when ?? {};
    if (w.action && !w.action.includes(ev.action)) return false;
    if (w.ipScope === 'external' && ev.ipInternal !== false) return false;
    if (w.ipScope === 'internal' && ev.ipInternal !== true) return false;
    if (w.offHours !== undefined && isOffHours(ev.receivedAt, this.config.workHours) !== w.offHours)
      return false;
    if (rule.pathRx && !(ev.path && rule.pathRx.test(ev.path))) return false;
    if (w.users && !(ev.user && w.users.includes(ev.user.toLowerCase()))) return false;
    const role = ev.user ? this.userRoles.get(ev.user.toLowerCase()) : undefined;
    if (w.unknownUser !== undefined) {
      if (!ev.user) return false;
      if ((role === undefined) !== w.unknownUser) return false;
    }
    if (w.roles && !w.roles.includes(role)) return false;
    if (w.newIpForUser) {
      // samo če uporabnika že poznamo (ima zgodovino) in tega IP-ja še ni uporabil
      const seen = ev.user && this.userIps.get(ev.user.toLowerCase());
      if (!seen || !ev.ip || seen.has(ev.ip)) return false;
    }
    return true;
  }

  inCooldown(key, now) {
    const last = this.lastFired.get(key);
    return last !== undefined && now - last < this.config.alerts.cooldownMinutes * 60_000;
  }

  fire(rule, key, now, events, vars) {
    this.lastFired.set(key, now);
    const last = events[events.length - 1];
    this.onAlert({
      createdAt: now,
      ruleId: rule.id,
      severity: rule.severity,
      title: fill(rule.title, { user: last.user, ip: last.ip, path: last.path, host: last.host, app: last.app, message: last.message, ...vars }),
      groupKey: key,
      eventCount: events.length,
      eventIds: events.map((e) => e.id).filter((id) => id !== undefined),
      sample: { user: last.user, ip: last.ip, path: last.path, protocol: last.protocol, host: last.host },
    });
  }

  /** Naloži znane pare uporabnik–IP iz baze (ob zagonu). */
  seedUserIps(rows) {
    for (const { user, ip } of rows) this.rememberIp(user, ip);
  }

  rememberIp(user, ip) {
    if (!user || !ip) return;
    const k = user.toLowerCase();
    if (!this.userIps.has(k)) this.userIps.set(k, new Set());
    this.userIps.get(k).add(ip);
  }

  /** @param {object} ev normaliziran dogodek (glej parsers/index.js) */
  process(ev) {
    this.evaluate(ev);
    if (ev.action === 'login_success') this.rememberIp(ev.user, ev.ip);
  }

  evaluate(ev) {
    const now = ev.receivedAt;
    for (const rule of this.rules) {
      if (!this.matches(rule, ev)) continue;

      if (rule.type === 'match') {
        // ključ brez poti: 60 zašifriranih datotek = 1 alarm (cooldown), ne 60
        const key = `${rule.id}|${ev.ip ?? ''}|${ev.user ?? ''}|${ev.host ?? ''}`;
        if (!this.inCooldown(key, now)) this.fire(rule, key, now, [ev], { count: 1 });
        continue;
      }

      if (rule.type === 'threshold') {
        const group = ev[rule.groupBy] ?? '(neznano)';
        const key = `${rule.id}|${group}`;
        const win = (this.windows.get(key) ?? []).filter((x) => now - x.t < rule.windowSeconds * 1000);
        win.push({ t: now, event: ev });
        if (win.length >= rule.count && !this.inCooldown(key, now)) {
          this.fire(rule, key, now, win.map((x) => x.event), { count: win.length });
          this.windows.delete(key);
        } else {
          this.windows.set(key, win);
        }
      }
    }
  }

  /** Počisti stara okna (kliči periodično, da pomnilnik ne raste). */
  sweep(now = Date.now()) {
    const maxWindow = Math.max(0, ...this.rules.map((r) => (r.windowSeconds ?? 0) * 1000));
    for (const [k, win] of this.windows) {
      if (!win.length || now - win[win.length - 1].t > maxWindow) this.windows.delete(k);
    }
    const cooldown = this.config.alerts.cooldownMinutes * 60_000;
    for (const [k, t] of this.lastFired) if (now - t > cooldown) this.lastFired.delete(k);
  }
}
