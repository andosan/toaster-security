// Toaster Security – namizni odjemalec.
// Ne zbira ničesar sam: poveže se na osrednji zbiralnik (na NAS-u ali strežniku)
// in prikaže nadzorno ploščo + sistemska obvestila ob alarmih.

const { app, BrowserWindow, Menu, ipcMain, shell } = require('electron');
const fs = require('node:fs');
const path = require('node:path');

const SETTINGS = () => path.join(app.getPath('userData'), 'settings.json');
let mainWindow = null;
let setupWindow = null;
let retryTimer = null;

function readSettings() {
  try {
    return JSON.parse(fs.readFileSync(SETTINGS(), 'utf8'));
  } catch {
    return null;
  }
}

function writeSettings(s) {
  fs.mkdirSync(path.dirname(SETTINGS()), { recursive: true });
  fs.writeFileSync(SETTINGS(), JSON.stringify(s, null, 2), { mode: 0o600 });
}

function openSetup() {
  if (setupWindow) return setupWindow.focus();
  setupWindow = new BrowserWindow({
    width: 480,
    height: 520,
    resizable: false,
    title: 'Toaster Security – povezava',
    backgroundColor: '#0f1216',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  setupWindow.setMenu(null);
  setupWindow.loadFile('setup.html');
  setupWindow.on('closed', () => (setupWindow = null));
}

function openMain() {
  const s = readSettings();
  if (!s?.serverUrl) return openSetup();

  if (!mainWindow) {
    mainWindow = new BrowserWindow({
      width: 1360,
      height: 900,
      title: 'Toaster Security',
      backgroundColor: '#0f1216',
      // Brez preload-a: oddaljena vsebina nima dostopa do Node/Electron API-jev
      webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
    });
    mainWindow.on('closed', () => (mainWindow = null));
    mainWindow.webContents.setWindowOpenHandler(({ url }) => {
      shell.openExternal(url);
      return { action: 'deny' };
    });
    // Ne dovoli navigacije stran od strežnika
    mainWindow.webContents.on('will-navigate', (e, url) => {
      if (new URL(url).origin !== new URL(s.serverUrl).origin) e.preventDefault();
    });
    mainWindow.webContents.on('did-fail-load', (_e, code, desc) => {
      if (code === -3) return; // preklicano (preusmeritev)
      mainWindow.loadFile('error.html', { query: { server: s.serverUrl, error: desc } });
      // samodejni ponovni poskus (npr. ko se laptop poveže na Tailscale)
      clearTimeout(retryTimer);
      retryTimer = setTimeout(() => mainWindow && openMain(), 30_000);
    });
  }
  const url = new URL(s.serverUrl);
  if (s.token) url.searchParams.set('token', s.token);
  mainWindow.loadURL(url.toString());
}

ipcMain.handle('save-settings', (_e, { serverUrl, token, autostart }) => {
  const u = new URL(serverUrl); // vrže napako, če URL ni veljaven
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('URL mora začeti s http:// ali https://');
  writeSettings({ serverUrl: u.origin, token: String(token ?? '').trim() });
  app.setLoginItemSettings({ openAtLogin: Boolean(autostart) });
  setupWindow?.close();
  openMain();
});
ipcMain.handle('get-settings', () => ({
  ...(readSettings() ?? {}),
  autostart: app.getLoginItemSettings().openAtLogin,
}));

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(() => {
    app.setAppUserModelId('si.toaster.security'); // potrebno za Windows obvestila
    Menu.setApplicationMenu(Menu.buildFromTemplate([
      {
        label: 'Toaster Security',
        submenu: [
          { label: 'Osveži', accelerator: 'F5', click: () => mainWindow?.reload() },
          { label: 'Nastavitve povezave …', click: openSetup },
          { type: 'separator' },
          { label: 'Izhod', role: 'quit' },
        ],
      },
      { label: 'Pogled', submenu: [{ role: 'zoomIn', label: 'Povečaj' }, { role: 'zoomOut', label: 'Pomanjšaj' }, { role: 'resetZoom', label: 'Ponastavi' }, { role: 'toggleDevTools', label: 'Orodja za razvijalce' }] },
    ]));
    openMain();
  });

  app.on('window-all-closed', () => app.quit());
}
