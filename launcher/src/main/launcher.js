const { BrowserWindow, nativeImage } = require('electron');
const { getPath } = require('./helper');
const fs = require('fs');
const config = require('../config/app.json');

function createLauncher() {
  const iconPath = getPath('./app/assets/img/icon-32.png');
  const icon = fs.existsSync(iconPath) ? nativeImage.createFromPath(iconPath) : nativeImage.createEmpty();

  const launcher = new BrowserWindow({
    title: `${config.name} — ${config.desc}`,
    frame: true,
    width: config.width,
    height: config.height,
    minWidth: 650,
    minHeight: 700,
    opacity: 0.96,
    show: false,
    center: true,
    resizable: config.resizable,
    autoHideMenuBar: false,
    alwaysOnTop: false,
    useContentSize: false,
    fullscreen: false,
    skipTaskbar: false,
    closable: true,
    icon: icon,
    webPreferences: {
      preload: getPath('./main/preload.js'),
      devTools: config.debug,
      nodeIntegration: false,
      contextIsolation: true
    }
  });

  return launcher;
}

module.exports = createLauncher;
