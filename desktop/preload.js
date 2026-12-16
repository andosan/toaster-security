const { contextBridge, ipcRenderer } = require('electron');

// Uporablja se samo v oknu za nastavitve (setup.html), nikoli za oddaljeno vsebino.
contextBridge.exposeInMainWorld('toaster', {
  saveSettings: (s) => ipcRenderer.invoke('save-settings', s),
  getSettings: () => ipcRenderer.invoke('get-settings'),
});
