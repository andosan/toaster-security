const $ = (id) => document.getElementById(id);
const SEV_LABEL = { low: 'nizka', medium: 'srednja', high: 'visoka', critical: 'kritično' };
const ACTION_LABEL = {
  login_success: 'prijava ✓', login_fail: 'prijava ✗', logout: 'odjava', share_access: 'dostop do mape',
  file_read: 'branje', file_write: 'pisanje', file_delete: 'brisanje', file_rename: 'preimenovanje',
  file_other: 'datoteka', ip_blocked: 'blokiran IP', other: 'drugo',
  site_down: 'stran ne deluje', site_up: 'stran deluje', ssl_expiring: 'SSL poteka', ssl_critical: 'SSL kritično',
  domain_expiring: 'domena poteka', domain_critical: 'domena kritično', dns_changed: 'sprememba DNS', dns_critical_change: 'DNS kritično',
};

let knownUsers = new Set();

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const fmtTime = (ms) => new Date(ms).toLocaleString('sl-SI', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const ago = (ms) => {
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return `pred ${s} s`;
  if (s < 3600) return `pred ${Math.round(s / 60)} min`;
  return `pred ${Math.round(s / 3600)} h`;
};
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
};
function userCell(u) {
  if (!u) return '';
  return knownUsers.has(u.toLowerCase()) ? esc(u) : `<span class="unknown-user" title="Ni na seznamu znanih uporabnikov">${esc(u)} ⚠</span>`;
}

async function loadSummary() {
  const s = await api('/api/summary');
  $('s-unacked').textContent = s.unackedAlerts;
  $('card-unacked').classList.toggle('hot', s.unackedAlerts > 0);
  $('s-crit').textContent = (s.alertsBySeverity24h.critical ?? 0) + (s.alertsBySeverity24h.high ?? 0);
  $('s-fails').textContent = s.loginFails24h;
  $('s-events').textContent = s.events24h;

  const st = $('status');
  st.className = 'status';
  if (!s.lastEventAt) {
    st.classList.add('warn');
    $('status-text').textContent = 'Zbiralnik teče, NAS še ni poslal dnevnikov';
  } else if (Date.now() - s.lastEventAt > s.silenceMinutes * 60_000) {
    st.classList.add('warn');
    $('status-text').textContent = `NAS molči (zadnji dogodek ${ago(s.lastEventAt)})`;
  } else {
    st.classList.add('ok');
    $('status-text').textContent = `Nadzor aktiven · zadnji dogodek ${ago(s.lastEventAt)}`;
  }

  $('ext-ips').innerHTML = s.externalIps24h.length
    ? s.externalIps24h.map((r) => `<tr><td class="ext">${esc(r.ip)}</td><td class="num">${r.n}</td></tr>`).join('')
    : '<tr><td style="color:var(--muted)">Ni zunanjih dostopov ✓</td></tr>';
  const others = s.topUsers24h.filter((r) => !knownUsers.has(r.user.toLowerCase()));
  $('users').innerHTML = others.map((r) => `<tr><td>${userCell(r.user)}</td><td class="num">${r.n}</td></tr>`).join('')
    || '<tr><td style="color:var(--muted)">Samo dovoljeni uporabniki ✓</td></tr>';
}

const ROLE_LABEL = { admin: 'admin', employee: 'zaposlena', family: 'družina' };
async function loadPeople() {
  const people = await api('/api/users/activity');
  $('people').innerHTML = people.map((p) => `
    <tr>
      <td><strong>${esc(p.name)}</strong></td>
      <td><span class="tag ${p.role === 'admin' ? 'role-admin' : ''}">${esc(ROLE_LABEL[p.role] ?? p.role)}</span></td>
      <td>${p.lastLoginAt ? `${fmtTime(p.lastLoginAt)} <span style="color:var(--muted)">(${ago(p.lastLoginAt)})</span>` : '<span style="color:var(--muted)">še nikoli</span>'}</td>
      <td>${esc(p.lastLoginIp)}${p.lastLoginVia ? ` <span style="color:var(--muted)">· ${esc(p.lastLoginVia)}</span>` : ''}</td>
      <td class="num">${p.logins24h}</td>
      <td class="num ${p.fails24h ? 'ext' : ''}">${p.fails24h}</td>
      <td class="num">${p.fileOps24h}</td>
      <td class="num ${p.deletes24h > 20 ? 'ext' : ''}">${p.deletes24h}</td>
    </tr>`).join('');
}

async function loadAlerts() {
  const only = $('only-unacked').checked ? '&unacked=1' : '';
  const alerts = await api(`/api/alerts?limit=100${only}`);
  $('alerts').innerHTML = alerts.length
    ? alerts.map((a) => `
      <li class="alert ${esc(a.severity)} ${a.acknowledged ? 'acked' : ''}">
        <span class="bar"></span>
        <div>
          <div class="title"><span class="sev ${esc(a.severity)}">${SEV_LABEL[a.severity] ?? esc(a.severity)}</span>${esc(a.title)}</div>
          <div class="meta">${fmtTime(a.created_at)} · pravilo ${esc(a.rule_id)}${a.event_count > 1 ? ` · ${a.event_count} dogodkov` : ''}</div>
        </div>
        ${a.acknowledged ? '<span class="meta">potrjeno</span>' : `<button data-ack="${a.id}">Potrdi</button>`}
      </li>`).join('')
    : `<li class="empty">${$('only-unacked').checked ? 'Ni odprtih alarmov 🎉' : 'Ni alarmov'}</li>`;
}

async function loadEvents() {
  const p = new URLSearchParams({ limit: '300' });
  if ($('f-action').value) p.set('action', $('f-action').value);
  if ($('f-q').value.trim()) p.set('q', $('f-q').value.trim());
  const events = await api(`/api/events?${p}`);
  $('events').innerHTML = events.map((e) => `
    <tr>
      <td>${fmtTime(e.received_at)}</td>
      <td><span class="tag ${esc(e.action)}">${ACTION_LABEL[e.action] ?? esc(e.action)}</span></td>
      <td>${userCell(e.user)}</td>
      <td class="${e.ip_internal === 0 ? 'ext' : ''}">${esc(e.ip)}</td>
      <td>${esc(e.protocol)}</td>
      <td class="msg">${esc(e.source === 'site-monitor' ? e.message : (e.path ?? e.message))}</td>
    </tr>`).join('');
}

function daysCell(d, warn, crit, extra = '') {
  if (d === null || d === undefined) return `<span class="muted">${extra || '–'}</span>`;
  const cls = d <= crit ? 'bad' : d <= warn ? 'warnc' : 'good';
  return `<span class="${cls}">${d} dni</span>`;
}

async function loadProjects() {
  const projects = await api('/api/projects');
  if (!projects.length) {
    $('projects').innerHTML = '<tr><td colspan="8" class="muted">Ni projektov. Dodaj jih v config/projects.json (glej config/projects.example.json).</td></tr>';
    return;
  }
  $('projects').innerHTML = projects.flatMap((p) => p.domains.map((d, i) => {
    const h = d.http;
    const status = !h ? '<span class="muted">čakam …</span>'
      : h.down ? `<span class="bad">● ne deluje</span> <span class="muted">${esc(h.error ?? 'HTTP ' + h.status)}</span>`
      : h.ok ? `<span class="good">● deluje</span> <span class="muted">${h.ms} ms</span>`
      : `<span class="warnc">● napaka</span> <span class="muted">${esc(h.error ?? 'HTTP ' + h.status)}</span>`;
    const tlsCell = d.tls?.error && !d.tls.validTo ? `<span class="bad">${esc(d.tls.error)}</span>`
      : d.tls && d.tls.authorized === false ? `<span class="bad">neveljaven</span>`
      : daysCell(d.tls?.daysLeft, 14, 3);
    const dnsCell = !d.dns ? '<span class="muted">–</span>'
      : d.dns.lastChange ? `<span class="warnc" title="${esc(d.dns.changes.map((c) => c.record).join(', '))}">spremenjeno ${ago(d.dns.lastChange)}</span>`
      : '<span class="good">brez sprememb</span>';
    const hdr = h?.headers;
    const hdrCount = hdr ? Object.values(hdr).filter(Boolean).length : null;
    const hdrCell = hdr ? `<span class="${hdrCount >= 4 ? 'good' : hdrCount >= 2 ? 'warnc' : 'bad'}" title="${esc(Object.entries(hdr).map(([k, v]) => (v ? '✓ ' : '✗ ') + k).join('\n'))}">${hdrCount}/${Object.keys(hdr).length}</span>` : '<span class="muted">–</span>';
    return `<tr>
      <td>${i === 0 ? `<strong>${esc(p.name)}</strong>` : ''}</td>
      <td><a href="https://${esc(d.domain)}" target="_blank" rel="noopener">${esc(d.domain)}</a></td>
      <td>${i === 0 && p.platform ? `<span class="tag">${esc(p.platform)}</span>` : ''}</td>
      <td>${status}</td>
      <td>${tlsCell}</td>
      <td>${daysCell(d.registration?.daysLeft, 30, 7, d.registration?.note ? 'ni podatka' : '')}</td>
      <td>${dnsCell}</td>
      <td>${hdrCell}</td>
    </tr>`;
  })).join('');
}

const refreshAll = () => Promise.all([loadSummary(), loadAlerts(), loadEvents(), loadPeople(), loadProjects()]).catch(showDown);
function showDown() {
  $('status').className = 'status down';
  $('status-text').textContent = 'Ni povezave z zbiralnikom';
}

// Osveževanje ob dogodkih, a največ vsakih 1,5 s
let pending = null;
const scheduleRefresh = () => { pending ??= setTimeout(() => { pending = null; refreshAll(); }, 1500); };

function connectStream() {
  const es = new EventSource('/api/stream');
  es.addEventListener('event', scheduleRefresh);
  es.addEventListener('alert-ack', scheduleRefresh);
  es.addEventListener('alert', (m) => {
    const a = JSON.parse(m.data);
    scheduleRefresh();
    if ('Notification' in window && Notification.permission === 'granted') {
      new Notification(`Toaster Security · ${SEV_LABEL[a.severity] ?? a.severity}`, { body: a.title, requireInteraction: a.severity === 'critical' });
    }
  });
  es.onerror = showDown;
  es.onopen = refreshAll;
}

$('alerts').addEventListener('click', async (e) => {
  const id = e.target.dataset?.ack;
  if (!id) return;
  e.target.disabled = true;
  await api(`/api/alerts/${id}/ack`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  refreshAll();
});
$('only-unacked').addEventListener('change', loadAlerts);
$('f-action').addEventListener('change', loadEvents);
let qTimer;
$('f-q').addEventListener('input', () => { clearTimeout(qTimer); qTimer = setTimeout(loadEvents, 300); });

if ('Notification' in window && Notification.permission === 'default') Notification.requestPermission();
api('/api/users').then((u) => { knownUsers = new Set(u.map((x) => x.name.toLowerCase())); }).finally(() => {
  refreshAll();
  connectStream();
  setInterval(loadSummary, 30_000);
});
