import { SEVERITY_ORDER } from '../engine/engine.js';

const COLORS = { low: '\x1b[36m', medium: '\x1b[33m', high: '\x1b[31m', critical: '\x1b[41m\x1b[97m' };

export class Notifier {
  constructor(alertsConfig, log = console) {
    this.cfg = alertsConfig;
    this.log = log;
    this.clients = new Set(); // SSE odjemalci (desktop UI)
  }

  addClient(res) {
    this.clients.add(res);
    res.on('close', () => this.clients.delete(res));
  }

  broadcast(type, data) {
    const payload = `event: ${type}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of this.clients) res.write(payload);
  }

  async alert(alert) {
    this.log.warn(`${COLORS[alert.severity] ?? ''}[ALARM ${alert.severity.toUpperCase()}]\x1b[0m ${alert.title}`);
    this.broadcast('alert', alert);

    const { ntfyUrl, ntfyToken, ntfyMinSeverity } = this.cfg;
    if (ntfyUrl && SEVERITY_ORDER[alert.severity] >= SEVERITY_ORDER[ntfyMinSeverity ?? 'high']) {
      // ntfy (odprtokodno, https://ntfy.sh): push obvestila na telefon prek aplikacije ntfy
      try {
        const headers = {
          Title: `Toaster Security: ${alert.severity.toUpperCase()}`,
          Priority: { low: '2', medium: '3', high: '4', critical: '5' }[alert.severity] ?? '3',
          Tags: alert.severity === 'critical' ? 'rotating_light' : 'warning',
        };
        if (ntfyToken) headers.Authorization = `Bearer ${ntfyToken}`;
        const res = await fetch(ntfyUrl, { method: 'POST', headers, body: alert.title });
        if (!res.ok) this.log.error(`[ntfy] HTTP ${res.status}`);
      } catch (err) {
        this.log.error(`[ntfy] ${err.message}`);
      }
    }

    const { webhookUrl, webhookMinSeverity } = this.cfg;
    if (webhookUrl && SEVERITY_ORDER[alert.severity] >= SEVERITY_ORDER[webhookMinSeverity]) {
      try {
        // Teams (Workflows/incoming webhook) in Slack oba sprejmeta {text}
        const res = await fetch(webhookUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ text: `🔥 Toaster Security [${alert.severity.toUpperCase()}] ${alert.title}` }),
        });
        if (!res.ok) this.log.error(`[webhook] HTTP ${res.status}`);
      } catch (err) {
        this.log.error(`[webhook] ${err.message}`);
      }
    }
  }
}
