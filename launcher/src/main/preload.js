const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electron', {
  click: (item) => {
    ipcRenderer.send('open-item', item);
  },
  exploreItem: (item) => {
    ipcRenderer.send('explore-item', item);
  },
  openUrl: (url) => {
    ipcRenderer.send('open-url', url);
  },
  on: (channel, func) => {
    ipcRenderer.on(channel, (e, ...args) => func(...args));
  },
  off: (channel, func) => {
    ipcRenderer.off(channel, func);
  },
  onToolStatus: (callback) => {
    ipcRenderer.on('tool-status', (e, status) => callback(status));
  },
  checkAI: () => {
    return ipcRenderer.invoke('check-ai');
  },
  queryAI: (prompt, filePath = null) => {
    return ipcRenderer.invoke('query-ai', prompt, filePath);
  },
  onAIAnalyzeFile: (callback) => {
    ipcRenderer.on('ai-analyze-file', (e, filePath) => callback(e, filePath));
  },
  discoverTools: () => {
    return ipcRenderer.invoke('discover-tools');
  },
  getSettings: () => {
    return ipcRenderer.invoke('get-settings');
  },
  saveSettings: (settings) => {
    return ipcRenderer.invoke('save-settings', settings);
  },
  nativeStatus: () => {
    return ipcRenderer.invoke('native-status');
  },
  nativeProcessList: () => {
    return ipcRenderer.invoke('native-process-list');
  },
  nativeReadMemory: (pid, address, size) => {
    return ipcRenderer.invoke('native-read-memory', pid, address, size);
  },
  nativeModuleInfo: (pid, moduleName) => {
    return ipcRenderer.invoke('native-module-info', pid, moduleName);
  }
});
