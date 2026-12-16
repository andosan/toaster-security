// Pošilja lažne Synology syslog sporočila, da preizkusiš zaznavanje brez pravega NAS-a.
// Uporaba: node tools/simulate.js [normal|bruteforce|ransomware|exfil|intruder|admin|all] [port]

import dgram from 'node:dgram';

const scenario = process.argv[2] ?? 'all';
const port = Number(process.argv[3] ?? 514);
const sock = dgram.createSocket('udp4');
const HOST = 'toaster-nas';

const msgs = [];
const line = (app, msg) => `<14>1 ${new Date().toISOString()} ${HOST} ${app} - - - ${msg}`;
const conn = (msg) => msgs.push(line('Connection', msg));
const file = (event, path, user, ip) =>
  msgs.push(line('WinFileService', `Event: ${event}, Path: ${path}, File/Folder: File, Size: 120.00 KB, User: ${user}, IP: ${ip}`));

const scenarios = {
  normal() {
    conn('User [majda] from [192.168.1.20] signed in to [DSM] successfully via [password].');
    conn('User [eva] from [192.168.1.31] via [CIFS(SMB3)] accessed shared folder [projekti].');
    file('read', '/projekti/klient-a/ponudba.docx', 'eva', '192.168.1.31');
    file('write', '/projekti/klient-a/ponudba-v2.docx', 'eva', '192.168.1.31');
    file('read', '/druzina/foto/2026/morje.jpg', 'majda', '192.168.1.20');
  },
  bruteforce() {
    for (let i = 0; i < 7; i++)
      conn(`User [admin] from [185.220.101.47] failed to sign in to [DSM] via [password] due to authorization failure.`);
    conn('Host [185.220.101.47] was blocked via [DSM].');
  },
  intruder() {
    conn('User [backup_svc] from [45.133.1.9] signed in to [DSM] successfully via [password].');
    file('read', '/projekti/klient-b/pogodba.pdf', 'backup_svc', '45.133.1.9');
  },
  admin() {
    conn('User [marko] from [192.168.1.10] signed in to [DSM] successfully via [password].');
    conn('User [marko] from [192.168.1.10] signed in to [DSM] successfully via [password].');
    conn('User [marko] from [192.168.1.77] signed in to [DSM] successfully via [password].');
  },
  ransomware() {
    for (let i = 0; i < 60; i++) file('rename', `/projekti/klient-a/dokument-${i}.docx.locked`, 'eva', '192.168.1.31');
    file('create', '/projekti/HOW_TO_DECRYPT_FILES.txt', 'eva', '192.168.1.31');
  },
  exfil() {
    for (let i = 0; i < 220; i++) file('read', `/projekti/arhiv/datoteka-${i}.pdf`, 'eva', '192.168.1.31');
  },
};

const run = scenario === 'all' ? Object.keys(scenarios) : [scenario];
for (const s of run) {
  if (!scenarios[s]) {
    console.error(`Neznan scenarij: ${s}. Možnosti: ${Object.keys(scenarios).join(', ')}, all`);
    process.exit(1);
  }
  scenarios[s]();
}

let i = 0;
function next() {
  if (i >= msgs.length) {
    console.log(`Poslanih ${msgs.length} sporočil (${run.join(', ')}) na 127.0.0.1:${port}`);
    return sock.close();
  }
  sock.send(msgs[i++], port, '127.0.0.1', () => setTimeout(next, 3));
}
next();
