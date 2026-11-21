const path = require('path');
const fs = require('fs');

let nativeAddon = null;

function loadNativeAddon() {
  try {
    const addonPath = path.resolve(__dirname, '..', '..', '..', 'rea', 'native', 'windows', 'build', 'rea-windows-x64.node');
    if (fs.existsSync(addonPath)) {
      nativeAddon = require(addonPath);
      return true;
    }
  } catch (e) {}
  return false;
}

function isLoaded() {
  return nativeAddon !== null;
}

function getProcessList() {
  if (!nativeAddon || !nativeAddon.getProcessList) return [];
  try {
    return nativeAddon.getProcessList();
  } catch (e) {
    return [];
  }
}

function readProcessMemory(pid, address, size) {
  if (!nativeAddon || !nativeAddon.readProcessMemory) return null;
  try {
    return nativeAddon.readProcessMemory(pid, address, size);
  } catch (e) {
    return null;
  }
}

function getModuleInfo(pid, moduleName) {
  if (!nativeAddon || !nativeAddon.getModuleInfo) return null;
  try {
    return nativeAddon.getModuleInfo(pid, moduleName);
  } catch (e) {
    return null;
  }
}

module.exports = {
  loadNativeAddon,
  isLoaded,
  getProcessList,
  readProcessMemory,
  getModuleInfo
};
