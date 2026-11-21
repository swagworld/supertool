const { Tray, Menu, nativeImage } = require('electron');
const { getPath, openBinFolder } = require('./helper');
const fs = require('fs');
const config = require('../config/app.json');

function createTray(app) {
  const iconPath = getPath('./app/assets/img/icon-32.png');
  let icon;
  try {
    if (fs.existsSync(iconPath)) {
      icon = nativeImage.createFromPath(iconPath);
    } else {
      icon = nativeImage.createEmpty();
    }
  } catch (e) {
    icon = nativeImage.createEmpty();
  }
  const tray = new Tray(icon);
  tray.setToolTip(config.productName || config.name);

  const context = Menu.buildFromTemplate([
    { label: 'Explore Tools', click() { openBinFolder(); } },
    { type: 'separator' },
    { label: 'Exit', click() { app.quit(); } }
  ]);

  tray.setContextMenu(context);
  return tray;
}

module.exports = createTray;
