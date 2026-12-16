import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { diffDns, daysLeft } from '../src/monitors/sites.js';
import { Engine } from '../src/engine/engine.js';

test('diffDns zazna spremembo NS', () => {
  const before = { NS: ['ns1.hostinger.com', 'ns2.hostinger.com'], A: ['1.1.1.1'] };
  const after = { NS: ['ns1.evil.example'], A: ['1.1.1.1'] };
  const d = diffDns(before, after);
  assert.equal(d.length, 1);
  assert.equal(d[0].record, 'NS');
});

test('diffDns brez sprememb', () => {
  const x = { NS: ['a'], MX: ['10 mx'], SPF: [] };
  assert.deepEqual(diffDns(x, structuredClone(x)), []);
});

test('daysLeft', () => {
  const now = Date.UTC(2026, 0, 1);
  assert.equal(daysLeft('2026-01-11T00:00:00Z', now), 10);
  assert.equal(daysLeft('neveljavno', now), null);
});

test('alarmi za strani se ločijo po domeni (cooldown)', () => {
  const rules = JSON.parse(readFileSync(new URL('../config/rules.json', import.meta.url)));
  const alerts = [];
  const e = new Engine(rules, { users: [], workHours: { days: [1, 2, 3, 4, 5], start: '07:00', end: '19:00' }, alerts: { cooldownMinutes: 10 } }, (a) => alerts.push(a));
  const ev = (host) => ({ receivedAt: Date.now(), action: 'site_down', host, app: 'Klient', message: 'x', user: null, ip: null, ipInternal: null });
  e.process(ev('a.si'));
  e.process(ev('a.si'));
  e.process(ev('b.si'));
  assert.deepEqual(alerts.map((a) => a.title), ['Stran ne deluje: a.si (Klient)', 'Stran ne deluje: b.si (Klient)']);
});
