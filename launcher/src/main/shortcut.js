const { globalShortcut } = require('electron');

function registerShortcuts() {
  globalShortcut.register('CommandOrControl+W', () => false);
}

module.exports = registerShortcuts;
