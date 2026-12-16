import { loadConfig, loadRules, loadProjects } from './config.js';
import { Store } from './store/db.js';
import { Engine } from './engine/engine.js';
import { Notifier } from './alerts/notifier.js';
import { startSyslog } from './collector/syslog.js';
import { startApi } from './api/server.js';
import { normalize } from './parsers/index.js';
import { parseCidr } from './util/ip.js';
import { SiteMonitor } from './monitors/sites.js';

const log = console;
const config = loadConfig();
const rules = loadRules();
const projects = loadProjects();
const cidrs = config.network.internalCidrs.map(parseCidr);
const startedAt = Date.now();

const isLoopback = ['127.0.0.1', 'localhost', '::1'].includes(config.api.host);
if (!isLoopback && !config.api.token) {
  log.error('[toaster] api.host ni lokalen, api.token pa je prazen. Nastavi žeton v config.local.json (glej README).');
  process.exit(1);
}

const store = new Store(config.storage.dbPath);
const notifier = new Notifier(config.alerts, log);

function raiseAlert(a) {
  const saved = store.insertAlert(a);
  notifier.alert(saved);
}

const engine = new Engine(rules, config, raiseAlert);
engine.seedUserIps(store.knownUserIps());

/** Skupna pot za vse dogodke: shrani → pravila → nadzorna plošča */
function ingest(ev) {
  ev.id = store.insertEvent(ev);
  engine.process(ev);
  notifier.broadcast('event', ev);
}

let lastEventAt = null;
let silenceAlerted = false;

const allowed = new Set(config.syslog.allowedSources ?? []);
const rejectedLogged = new Set();

const stopSyslog = startSyslog(config.syslog, (line, addr) => {
  // Sprejemamo samo dnevnike od NAS-a, sicer bi lahko kdorkoli v omrežju podtikal lažne dogodke
  if (allowed.size && !allowed.has(addr)) {
    if (!rejectedLogged.has(addr)) {
      rejectedLogged.add(addr);
      log.warn(`[syslog] Zavrnjen vir ${addr} (ni v syslog.allowedSources)`);
    }
    return;
  }
  try {
    const ev = normalize(line, addr, cidrs);
    lastEventAt = ev.receivedAt;
    silenceAlerted = false;
    ingest(ev);
  } catch (err) {
    log.error(`[collector] napaka pri obdelavi: ${err.message}`);
  }
}, log);

const sites = new SiteMonitor(projects, store, (partial) => {
  try {
    const now = Date.now();
    ingest({
      receivedAt: now, ts: new Date(now).toISOString(), severity: null,
      user: null, ip: null, ipInternal: null, ...partial,
    });
  } catch (err) {
    log.error(`[sites] napaka pri obdelavi: ${err.message}`);
  }
}, log);
sites.start();

const api = startApi(config.api, { store, notifier, rules, config, projects, startedAt }, log);

// Periodična opravila
const timers = [
  setInterval(() => engine.sweep(), 5 * 60_000),
  setInterval(() => {
    const n = store.prune(config.storage.retentionDays);
    if (n) log.info(`[store] Izbrisanih ${n} starih dogodkov`);
  }, 6 * 3_600_000),
  // Če NAS nenadoma utihne (izklop, napad, ki ugasne logiranje), je to sumljivo
  setInterval(() => {
    const limit = config.alerts.silenceMinutes * 60_000;
    if (lastEventAt && !silenceAlerted && Date.now() - lastEventAt > limit) {
      silenceAlerted = true;
      raiseAlert({
        createdAt: Date.now(),
        ruleId: 'nas-silent',
        severity: 'medium',
        title: `NAS ne pošilja dnevnikov že več kot ${config.alerts.silenceMinutes} min`,
        groupKey: 'nas-silent',
        eventCount: 0,
        eventIds: [],
        sample: {},
      });
    }
  }, 60_000),
];

log.info(`[toaster] Toaster Security teče. Pravil: ${rules.length}, uporabnikov: ${(config.users ?? []).length}, projektov: ${projects.length}`);

function shutdown() {
  log.info('[toaster] Ustavljam ...');
  timers.forEach(clearInterval);
  sites.stop();
  stopSyslog();
  api.close();
  store.close();
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
