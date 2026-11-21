const { app, BrowserWindow } = require('electron');
const path = require('path');
const createLauncher = require('./main/launcher');
const createSplash = require('./main/splash');
const createMenu = require('./main/menu');
const createTray = require('./main/tray');
const registerShortcuts = require('./main/shortcut');
const registerIPC = require('./main/ipc');
const { checkToolStatus, getPath, formatUrl, loadSettings, resolveBaseDir } = require('./main/helper');
const { loadNativeAddon } = require('./main/native');

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  let launcher = null;
  let tray = null;

  app.on('second-instance', () => {
    if (launcher) {
      if (launcher.isMinimized()) launcher.restore();
      launcher.focus();
    }
  });

  app.whenReady().then(async () => {
    const splash = createSplash();

    resolveBaseDir();
    loadNativeAddon();
    registerIPC();
    registerShortcuts();

    launcher = createLauncher();
    createMenu(launcher);
    tray = createTray(app);

    launcher.loadURL(formatUrl({
      pathname: getPath('index.html'),
      protocol: 'file:',
      slashes: true
    }));

    launcher.once('ready-to-show', async () => {
      setTimeout(() => {
        splash.close();
        launcher.show();
      }, 1800);

      const status = await checkToolStatus();
      launcher.webContents.send('tool-status', status);
    });

    launcher.on('close', (e) => {
      const settings = loadSettings();
      if (settings.minimizeToTray) {
        e.preventDefault();
        launcher.hide();
      }
    });
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
}
