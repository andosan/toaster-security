import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, isAbsolute } from 'node:path';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function deepMerge(base, over) {
  for (const [k, v] of Object.entries(over)) {
    if (v && typeof v === 'object' && !Array.isArray(v) && typeof base[k] === 'object') {
      deepMerge(base[k], v);
    } else {
      base[k] = v;
    }
  }
  return base;
}

/** Naloži config/config.json in (če obstaja) config/config.local.json, ki ga ne commitamo (webhook URL ipd.). */
export function loadConfig() {
  const cfg = JSON.parse(readFileSync(join(ROOT, 'config', 'config.json'), 'utf8'));
  const localPath = process.env.TOASTER_LOCAL_CONFIG ?? join(ROOT, 'config', 'config.local.json');
  if (existsSync(localPath)) deepMerge(cfg, JSON.parse(readFileSync(localPath, 'utf8')));
  if (!isAbsolute(cfg.storage.dbPath)) cfg.storage.dbPath = join(ROOT, cfg.storage.dbPath);
  return cfg;
}

/** Naročniški projekti (config/projects.json). Manjka datoteka = prazen seznam. */
export function loadProjects() {
  const p = process.env.TOASTER_PROJECTS ?? join(ROOT, 'config', 'projects.json');
  if (!existsSync(p)) return [];
  return JSON.parse(readFileSync(p, 'utf8'));
}

export function loadRules() {
  return JSON.parse(readFileSync(join(ROOT, 'config', 'rules.json'), 'utf8'));
}
