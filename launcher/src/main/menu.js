const { Menu, app, dialog } = require('electron');
const { reload, restart, openBinFolder, openUrl } = require('./helper');
const config = require('../config/app.json');

function createMenu(launcher) {
  const menu = Menu.buildFromTemplate(getTemplate(launcher));
  Menu.setApplicationMenu(menu);
}

function getTemplate(launcher) {
  const fileSubmenu = [
    {
      label: 'Open File for Analysis',
      click() {
        dialog.showOpenDialog({
          properties: ['openFile'],
          filters: [
            { name: 'All Files', extensions: ['*'] },
            { name: 'Executables', extensions: ['exe', 'dll', 'sys', 'drv'] },
            { name: 'Archives', extensions: ['zip', 'rar', '7z'] }
          ]
        }).then(result => {
          if (!result.canceled && result.filePaths.length > 0) {
            launcher.webContents.send('switch-to-ai');
            setTimeout(() => {
              launcher.webContents.send('ai-analyze-file', result.filePaths[0]);
            }, 300);
          }
        });
      }
    },
    {
      label: 'Search Tools',
      accelerator: 'Ctrl+F',
      click() { launcher.webContents.send('open-search'); }
    },
    { type: 'separator' },
    {
      label: 'Explore Tools',
      accelerator: 'Ctrl+E',
      click() { openBinFolder(); }
    }
  ];

  const advancedSubmenu = [
    {
      label: 'Settings',
      accelerator: 'Ctrl+S',
      click() { launcher.webContents.send('open-settings'); }
    },
    { type: 'separator' },
    {
      label: 'Restart',
      accelerator: 'Ctrl+R',
      click() { restart(app); }
    }
  ];

  if (config.debug) {
    advancedSubmenu.push({
      label: 'Reload',
      click() { reload(launcher); }
    });
  }

  return [
    { label: 'File', submenu: fileSubmenu },
    { label: 'Advanced', submenu: advancedSubmenu },
    {
      label: 'Help',
      submenu: [
        {
          label: 'About',
          accelerator: 'Ctrl+A',
          click() { launcher.webContents.send('open-about'); }
        },
        { type: 'separator' },
        {
          label: 'Discord',
          click() { openUrl('https://discord.gg/ojailbreaks'); }
        }
      ]
    }
  ];
}

module.exports = createMenu;
