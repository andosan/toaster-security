import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSyslog } from '../src/parsers/syslog.js';
import { normalize } from '../src/parsers/index.js';
import { parseCidr, isInternal } from '../src/util/ip.js';

const cidrs = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8'].map(parseCidr);

test('RFC 5424', () => {
  const s = parseSyslog('<14>1 2026-12-16T10:00:00+01:00 nas Connection - - - Hello world');
  assert.equal(s.host, 'nas');
  assert.equal(s.app, 'Connection');
  assert.equal(s.msg, 'Hello world');
  assert.equal(s.ts, '2026-12-16T09:00:00.000Z');
});

test('RFC 3164', () => {
  const s = parseSyslog('<14>Dec 16 10:00:00 nas Connection: User [eva] from [1.2.3.4] signed out of [DSM].');
  assert.equal(s.host, 'nas');
  assert.equal(s.app, 'Connection');
  assert.match(s.msg, /^User \[eva\]/);
});

test('Synology uspešna prijava od zunaj', () => {
  const e = normalize('<14>1 - nas Connection - - - User [marko] from [8.8.8.8] signed in to [DSM] successfully via [password].', '192.168.1.5', cidrs);
  assert.equal(e.action, 'login_success');
  assert.equal(e.user, 'marko');
  assert.equal(e.ip, '8.8.8.8');
  assert.equal(e.ipInternal, false);
});

test('Synology neuspela prijava', () => {
  const e = normalize('<14>1 - nas Connection - - - User [admin] from [192.168.1.9] failed to sign in to [DSM] via [password] due to authorization failure.', null, cidrs);
  assert.equal(e.action, 'login_fail');
  assert.equal(e.ipInternal, true);
});

test('Synology prenos datoteke (SMB) – pot z vejico', () => {
  const e = normalize('<14>1 - nas WinFileService - - - Event: delete, Path: /projekti/a, b.docx, File/Folder: File, Size: 1 KB, User: eva, IP: 192.168.1.31', null, cidrs);
  assert.equal(e.action, 'file_delete');
  assert.equal(e.path, '/projekti/a, b.docx');
  assert.equal(e.user, 'eva');
  assert.equal(e.protocol, 'SMB');
});

test('generični parser: sshd', () => {
  const e = normalize('<38>Dec 16 10:00:00 nas sshd[123]: Failed password for invalid user test from 45.1.2.3 port 22', null, cidrs);
  assert.equal(e.action, 'login_fail');
  assert.equal(e.ip, '45.1.2.3');
});

test('notranji / zunanji IP', () => {
  assert.equal(isInternal('192.168.1.1', cidrs), true);
  assert.equal(isInternal('172.32.0.1', cidrs), false);
  assert.equal(isInternal('::ffff:10.1.1.1', cidrs), true);
  assert.equal(isInternal(null, cidrs), null);
});
