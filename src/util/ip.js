const IPV4_RX = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;

export function findIPv4(text) {
  const m = IPV4_RX.exec(text ?? '');
  return m ? m[0] : null;
}

export function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const n = parts.map(Number);
  if (n.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
  return ((n[0] << 24) >>> 0) + (n[1] << 16) + (n[2] << 8) + n[3];
}

export function parseCidr(cidr) {
  const [base, bitsStr] = cidr.split('/');
  const bits = bitsStr === undefined ? 32 : Number(bitsStr);
  const baseInt = ipv4ToInt(base);
  if (baseInt === null || !(bits >= 0 && bits <= 32)) throw new Error(`Neveljaven CIDR: ${cidr}`);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return { net: (baseInt & mask) >>> 0, mask };
}

/**
 * true = notranji naslov, false = zunanji, null = ni IP-ja / ne prepoznamo.
 * @param {string|null} ip
 * @param {{net:number,mask:number}[]} cidrs
 */
export function isInternal(ip, cidrs) {
  if (!ip) return null;
  let addr = ip.trim().toLowerCase();
  if (addr.startsWith('::ffff:')) addr = addr.slice(7);
  if (addr.includes(':')) {
    // IPv6: loopback, link-local, unique-local štejemo kot notranje
    if (addr === '::1' || addr.startsWith('fe80:') || /^f[cd][0-9a-f]{2}:/.test(addr)) return true;
    return false;
  }
  const n = ipv4ToInt(addr);
  if (n === null) return null;
  return cidrs.some((c) => ((n & c.mask) >>> 0) === c.net);
}
