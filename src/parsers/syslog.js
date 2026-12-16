// Razčleni syslog vrstico v formatu RFC 5424 (IETF) ali RFC 3164 (BSD).
// Synology Log Center podpira oba formata.

const RX_5424 =
  /^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (.*))?$/s;
const RX_3164 =
  /^<(\d{1,3})>([A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})(?: \d{4})? (\S+) ([^:\s[]+)(?:\[\d+\])?: ?(.*)$/s;
const RX_PRI = /^<(\d{1,3})>(.*)$/s;

function nil(v) {
  return v === '-' || v === undefined ? null : v;
}

function parse3164Date(str) {
  const d = new Date(`${str} ${new Date().getFullYear()}`);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/**
 * @returns {{facility:number|null, severity:number|null, ts:string|null, host:string|null, app:string|null, msg:string}}
 */
export function parseSyslog(line) {
  const text = line.replace(/[\r\n]+$/, '');
  let m = RX_5424.exec(text);
  if (m) {
    const pri = Number(m[1]);
    const ts = nil(m[2]);
    return {
      facility: pri >> 3,
      severity: pri & 7,
      ts: ts && !Number.isNaN(Date.parse(ts)) ? new Date(ts).toISOString() : null,
      host: nil(m[3]),
      app: nil(m[4]),
      msg: (m[8] ?? '').replace(/^﻿/, ''),
    };
  }
  m = RX_3164.exec(text);
  if (m) {
    const pri = Number(m[1]);
    return {
      facility: pri >> 3,
      severity: pri & 7,
      ts: parse3164Date(m[2]),
      host: m[3],
      app: m[4],
      msg: m[5],
    };
  }
  m = RX_PRI.exec(text);
  if (m) {
    const pri = Number(m[1]);
    return { facility: pri >> 3, severity: pri & 7, ts: null, host: null, app: null, msg: m[2] };
  }
  return { facility: null, severity: null, ts: null, host: null, app: null, msg: text };
}
