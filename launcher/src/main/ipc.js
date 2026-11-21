const { ipcMain } = require('electron');
const { openItem, exploreItem, openUrl, loadSettings, saveSettings, discoverTools } = require('./helper');
const SupertoolAI = require('./ai');
const native = require('./native');

const ai = new SupertoolAI();

function registerIPC() {
  ipcMain.on('open-item', (e, item) => {
    openItem(item);
  });

  ipcMain.on('explore-item', (e, item) => {
    exploreItem(item);
  });

  ipcMain.on('open-url', (e, href) => {
    openUrl(href);
  });

  ipcMain.handle('get-settings', async () => {
    return loadSettings();
  });

  ipcMain.handle('save-settings', async (e, settings) => {
    return saveSettings(settings);
  });

  ipcMain.handle('check-ai', async () => {
    return ai.checkAvailability();
  });

  ipcMain.handle('query-ai', async (e, prompt, filePath) => {
    try {
      return { success: true, response: await ai.query(prompt, filePath) };
    } catch (err) {
      return { success: false, error: err.message };
    }
  });

  ipcMain.handle('discover-tools', async () => {
    return discoverTools();
  });

  ipcMain.handle('native-status', async () => {
    return { loaded: native.isLoaded() };
  });

  ipcMain.handle('native-process-list', async () => {
    return native.getProcessList();
  });

  ipcMain.handle('native-read-memory', async (e, pid, address, size) => {
    return native.readProcessMemory(pid, address, size);
  });

  ipcMain.handle('native-module-info', async (e, pid, moduleName) => {
    return native.getModuleInfo(pid, moduleName);
  });

  ipcMain.on('run-installer', (e, installerPath) => {
    const { execFile } = require('child_process');
    execFile(installerPath, [], { detached: true }, () => {});
  });
}

module.exports = registerIPC;
