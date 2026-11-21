const { app, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const url = require('url');
const crypto = require('crypto');
const { execFile } = require('child_process');
const config = require('../config/app.json');
const itemsConfig = require('../config/items.json');

let baseDir = '';
let toolsDir = '';

function resolveBaseDir() {
  const appDir = path.dirname(app.getAppPath());
  const supertoolRoot = path.resolve(appDir, '..');
  baseDir = supertoolRoot;
  toolsDir = path.join(supertoolRoot, config.toolsDir || 'tools');

  const settings = loadSettings();
  if (settings.baseDir && fs.existsSync(settings.baseDir)) {
    baseDir = settings.baseDir;
    toolsDir = path.join(settings.baseDir, config.toolsDir || 'tools');
  }
}

function getPath(relative) {
  return path.join(__dirname, '..', relative);
}

function formatUrl(opts) {
  return url.format(opts);
}

function getSettingsPath() {
  return path.join(app.getPath('userData'), 'settings.json');
}

function loadSettings() {
  try {
    const settingsPath = getSettingsPath();
    if (fs.existsSync(settingsPath)) {
      return JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    }
  } catch (e) {}
  return {
    minimizeToTray: false,
    disabledSlugs: [],
    baseDir: '',
    aiApiKey: ''
  };
}

function saveSettings(settings) {
  try {
    const settingsPath = getSettingsPath();
    fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2), 'utf8');
    return true;
  } catch (e) {
    return false;
  }
}

function openItem(item) {
  if (!item || !item.path) return;

  let fullPath;
  if (item.path.startsWith('/../')) {
    fullPath = path.join(baseDir, item.path.replace('/../', '/'));
  } else {
    fullPath = path.join(toolsDir, item.path);
  }

  if (!fs.existsSync(fullPath)) return;

  const ext = path.extname(fullPath).toLowerCase();
  if (ext === '.exe') {
    execFile(fullPath, { cwd: path.dirname(fullPath) }, () => {});
  } else {
    shell.openPath(fullPath);
  }
}

function exploreItem(item) {
  if (!item || !item.path) return;

  let fullPath;
  if (item.path.startsWith('/../')) {
    fullPath = path.join(baseDir, item.path.replace('/../', '/'));
  } else {
    fullPath = path.join(toolsDir, item.path);
  }

  const dir = fs.statSync(fullPath).isDirectory() ? fullPath : path.dirname(fullPath);
  if (fs.existsSync(dir)) {
    shell.openPath(dir);
  }
}

function openBinFolder() {
  if (fs.existsSync(toolsDir)) {
    shell.openPath(toolsDir);
  }
}

async function checkToolStatus() {
  const items = itemsConfig.items || [];
  const found = [];
  const missing = [];

  for (const item of items) {
    let fullPath;
    if (item.path.startsWith('/../')) {
      fullPath = path.join(baseDir, item.path.replace('/../', '/'));
    } else {
      fullPath = path.join(toolsDir, item.path);
    }

    if (fs.existsSync(fullPath)) {
      found.push(item.slug);
    } else {
      missing.push(item.slug);
    }
  }

  const total = items.length;
  const color = missing.length === 0 ? 'green' : missing.length > total / 2 ? 'red' : 'orange';
  const message = `${found.length}/${total} tools available`;

  return { found, missing, message, color };
}

async function discoverTools() {
  if (!fs.existsSync(toolsDir)) return [];

  const discovered = [];
  const entries = fs.readdirSync(toolsDir, { withFileTypes: true });

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const toolDir = path.join(toolsDir, entry.name);
    const exes = findExecutables(toolDir, 2);
    for (const exe of exes) {
      const relPath = '/' + path.relative(toolsDir, exe).replace(/\\/g, '/');
      const existing = itemsConfig.items.find(i => i.path === relPath);
      if (!existing) {
        discovered.push({
          name: path.basename(exe, '.exe'),
          path: relPath,
          dir: entry.name,
          fullPath: exe
        });
      }
    }
  }

  return discovered;
}

function findExecutables(dir, maxDepth, currentDepth = 0) {
  if (currentDepth >= maxDepth) return [];
  const results = [];
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isFile() && entry.name.endsWith('.exe')) {
        if (!entry.name.startsWith('unins') && !entry.name.includes('setup')) {
          results.push(full);
        }
      } else if (entry.isDirectory() && !entry.name.startsWith('.')) {
        results.push(...findExecutables(full, maxDepth, currentDepth + 1));
      }
    }
  } catch (e) {}
  return results;
}

function openUrl(href) {
  shell.openExternal(href);
}

function openChangelog() {
  openUrl(`${config.url}`);
}

function reload(launcher) {
  if (launcher) launcher.webContents.reload();
}

function restart(app) {
  app.relaunch();
  app.exit(0);
}

function downloadPackages() {}

function downloadAIAssistant() {}

module.exports = {
  resolveBaseDir,
  getPath,
  formatUrl,
  loadSettings,
  saveSettings,
  openItem,
  exploreItem,
  openBinFolder,
  checkToolStatus,
  discoverTools,
  openUrl,
  openChangelog,
  reload,
  restart,
  downloadPackages,
  downloadAIAssistant
};
