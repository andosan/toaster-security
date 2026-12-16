import { parseSyslog } from './syslog.js';
import { parseSynology } from './synology.js';
import { parseGeneric } from './generic.js';
import { isInternal } from '../util/ip.js';

/**
 * Iz surove syslog vrstice naredi normaliziran dogodek.
 * @param {string} line
 * @param {string} remoteAddr naslov naprave, ki je poslala log
 * @param {{net:number,mask:number}[]} cidrs notranja omrežja
 */
export function normalize(line, remoteAddr, cidrs, now = Date.now()) {
  const s = parseSyslog(line);
  const parsed = parseSynology(s.msg, s.app) ?? parseGeneric(s.msg);
  const ip = parsed.ip || null;
  return {
    receivedAt: now,
    ts: s.ts ?? new Date(now).toISOString(),
    source: remoteAddr ?? null,
    host: s.host,
    app: s.app,
    severity: s.severity,
    action: parsed.action,
    user: parsed.user || null,
    ip,
    ipInternal: isInternal(ip, cidrs),
    path: parsed.path ?? null,
    protocol: parsed.protocol ?? parsed.service ?? null,
    message: s.msg,
  };
}
