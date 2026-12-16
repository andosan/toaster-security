import dgram from 'node:dgram';
import net from 'node:net';

/**
 * Posluša syslog na UDP in TCP. Za vsako vrstico pokliče onLine(line, remoteAddr).
 * TCP podpira oba načina uokvirjanja: "octet counting" (RFC 6587: "123 <34>1 ...")
 * in ločevanje z novo vrstico.
 */
export function startSyslog({ host, udpPort, tcpPort }, onLine, log = console) {
  const servers = [];

  if (udpPort) {
    const udp = dgram.createSocket('udp4');
    udp.on('message', (buf, rinfo) => {
      for (const line of buf.toString('utf8').split(/\r?\n/)) if (line.trim()) onLine(line, rinfo.address);
    });
    udp.on('error', (err) => log.error(`[syslog] UDP napaka: ${err.message}`));
    udp.bind(udpPort, host, () => log.info(`[syslog] UDP posluša na ${host}:${udpPort}`));
    servers.push(udp);
  }

  if (tcpPort) {
    const tcp = net.createServer((sock) => {
      const addr = sock.remoteAddress?.replace(/^::ffff:/, '');
      let buf = '';
      sock.setEncoding('utf8');
      sock.on('data', (chunk) => {
        buf += chunk;
        while (buf.length) {
          const oc = /^(\d+) /.exec(buf);
          if (oc) {
            const len = Number(oc[1]);
            const start = oc[0].length;
            if (buf.length < start + len) break;
            const line = buf.slice(start, start + len);
            buf = buf.slice(start + len);
            if (line.trim()) onLine(line, addr);
            continue;
          }
          const nl = buf.indexOf('\n');
          if (nl === -1) break;
          const line = buf.slice(0, nl);
          buf = buf.slice(nl + 1);
          if (line.trim()) onLine(line, addr);
        }
        if (buf.length > 1_000_000) buf = ''; // zaščita pred zlorabo
      });
      sock.on('error', () => {});
    });
    tcp.on('error', (err) => log.error(`[syslog] TCP napaka: ${err.message}`));
    tcp.listen(tcpPort, host, () => log.info(`[syslog] TCP posluša na ${host}:${tcpPort}`));
    servers.push(tcp);
  }

  return () => servers.forEach((s) => s.close());
}
