import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Engine, isOffHours } from '../src/engine/engine.js';

const rules = JSON.parse(readFileSync(new URL('../config/rules.json', import.meta.url)));
const config = {
  users: [
    { name: 'majda', role: 'family' },
    { name: 'eva', role: 'employee' },
    { name: 'marko', role: 'admin' },
  ],
  workHours: { days: [1, 2, 3, 4, 5], start: '07:00', end: '19:00' },
  alerts: { cooldownMinutes: 10 },
};
// sreda, 16. 12. 2026, 10:00 lokalno = delovni čas
const WORK = new Date(2026, 11, 16, 10, 0).getTime();
const NIGHT = new Date(2026, 11, 16, 2, 0).getTime();

function setup() {
  const alerts = [];
  const engine = new Engine(rules, config, (a) => alerts.push(a));
  return { engine, alerts, ids: () => alerts.map((a) => a.ruleId) };
}
const ev = (o) => ({ receivedAt: WORK, ipInternal: true, user: null, ip: null, path: null, ...o });

test('delovni čas', () => {
  assert.equal(isOffHours(WORK, config.workHours), false);
  assert.equal(isOffHours(NIGHT, config.workHours), true);
});

test('normalna prijava v delovnem času ne sproži alarma', () => {
  const { engine, alerts } = setup();
  engine.process(ev({ action: 'login_success', user: 'eva', ip: '192.168.1.31' }));
  assert.equal(alerts.length, 0);
});

test('brute force: 5 neuspelih prijav z istega IP-ja', () => {
  const { engine, ids } = setup();
  for (let i = 0; i < 5; i++) engine.process(ev({ action: 'login_fail', user: 'admin', ip: '1.2.3.4', ipInternal: false, receivedAt: WORK + i }));
  assert.ok(ids().includes('brute-force'));
  assert.equal(ids().filter((x) => x === 'brute-force').length, 1);
});

test('neznan uporabnik se prijavi', () => {
  const { engine, ids } = setup();
  engine.process(ev({ action: 'login_success', user: 'hacker', ip: '1.2.3.4', ipInternal: false }));
  assert.ok(ids().includes('unknown-user-login'));
  assert.ok(ids().includes('external-login-success'));
});

test('admin z novega IP-ja (šele ko ima zgodovino)', () => {
  const { engine, ids } = setup();
  engine.process(ev({ action: 'login_success', user: 'marko', ip: '192.168.1.10' }));
  assert.ok(!ids().includes('admin-new-ip'), 'prva prijava se "nauči" IP');
  assert.ok(ids().includes('admin-login'));
  engine.process(ev({ action: 'login_success', user: 'marko', ip: '192.168.1.10', receivedAt: WORK + 1 }));
  assert.ok(!ids().includes('admin-new-ip'));
  engine.process(ev({ action: 'login_success', user: 'Marko', ip: '192.168.1.77', receivedAt: WORK + 2 }));
  assert.ok(ids().includes('admin-new-ip'));
});

test('ransomware končnica in množično preimenovanje', () => {
  const { engine, ids } = setup();
  for (let i = 0; i < 50; i++) engine.process(ev({ action: 'file_rename', user: 'eva', path: `/p/f${i}.docx.locked`, receivedAt: WORK + i }));
  assert.ok(ids().includes('ransomware-extension'));
  assert.ok(ids().includes('mass-rename'));
});

test('cooldown prepreči spam', () => {
  const { engine, ids } = setup();
  for (let i = 0; i < 5; i++) engine.process(ev({ action: 'login_success', user: 'eva', ip: '8.8.8.8', ipInternal: false, receivedAt: WORK + i }));
  assert.equal(ids().filter((x) => x === 'external-login-success').length, 1);
});

test('zaposlena ponoči veliko dostopa do datotek', () => {
  const { engine, ids } = setup();
  for (let i = 0; i < 20; i++) engine.process(ev({ action: 'file_read', user: 'eva', path: `/p/${i}`, receivedAt: NIGHT + i }));
  assert.ok(ids().includes('employee-off-hours-files'));
});
