// Prepoznavanje sporočil Synology DSM (Log Center → Log Sending).
// POZOR: vzorci so narejeni po znanih formatih DSM 7 in jih je treba preveriti
// na pravih dnevnikih vašega NAS-a (glej README, razdelek "Preverjanje parserja").

const B = '\\[([^\\]]*)\\]'; // [vrednost]

const CONNECTION_PATTERNS = [
  {
    rx: new RegExp(`User ${B} from ${B} signed in to ${B} successfully`, 'i'),
    map: (m) => ({ action: 'login_success', user: m[1], ip: m[2], service: m[3] }),
  },
  {
    rx: new RegExp(`User ${B} from ${B} failed to (?:sign|log) in to ${B}`, 'i'),
    map: (m) => ({ action: 'login_fail', user: m[1], ip: m[2], service: m[3] }),
  },
  {
    rx: new RegExp(`User ${B} from ${B} (?:signed|logged) out (?:of|from) ${B}`, 'i'),
    map: (m) => ({ action: 'logout', user: m[1], ip: m[2], service: m[3] }),
  },
  {
    rx: new RegExp(`Host ${B} was blocked (?:via|by) ${B}`, 'i'),
    map: (m) => ({ action: 'ip_blocked', ip: m[1], service: m[2] }),
  },
  {
    rx: new RegExp(`User ${B} from ${B} via ${B} accessed shared folder ${B}`, 'i'),
    map: (m) => ({ action: 'share_access', user: m[1], ip: m[2], protocol: m[3], path: m[4] }),
  },
];

const FILE_EVENT_MAP = {
  read: 'file_read',
  write: 'file_write',
  create: 'file_write',
  mkdir: 'file_write',
  'create folder': 'file_write',
  upload: 'file_write',
  download: 'file_read',
  delete: 'file_delete',
  rename: 'file_rename',
  move: 'file_rename',
};

function detectProtocol(app, msg) {
  const s = `${app ?? ''} ${msg}`;
  if (/WinFileService|SMB|CIFS/i.test(s)) return 'SMB';
  if (/AFP/i.test(s)) return 'AFP';
  if (/WebDAV/i.test(s)) return 'WebDAV';
  if (/FTP/i.test(s)) return 'FTP';
  if (/FileStation|File Station/i.test(s)) return 'FileStation';
  return null;
}

function parseFileTransfer(msg, app) {
  const ev = /Event:\s*([a-z ]+?)\s*(?:,|$)/i.exec(msg);
  const path = /Path:\s*(.+?)\s*(?:,\s*(?:File\/Folder|Size|User|IP|Event):|$)/i.exec(msg);
  if (!ev || !path) return null;
  const user = /User:\s*([^,]+?)\s*(?:,|$)/i.exec(msg);
  const ip = /IP:\s*([^,\s]+)/i.exec(msg);
  const kind = ev[1].toLowerCase();
  return {
    action: FILE_EVENT_MAP[kind] ?? 'file_other',
    path: path[1],
    user: user?.[1] ?? null,
    ip: ip?.[1] ?? null,
    protocol: detectProtocol(app, msg),
  };
}

/** @returns {object|null} delni dogodek ali null, če sporočilo ni prepoznano */
export function parseSynology(msg, app) {
  for (const p of CONNECTION_PATTERNS) {
    const m = p.rx.exec(msg);
    if (m) return { protocol: null, ...p.map(m) };
  }
  return parseFileTransfer(msg, app);
}
