const https = require('https');
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const config = require('../config/app.json');

class SupertoolAI {
  constructor() {
    this.model = config.ai.model || 'minimax-m3.1-flash-free';
    this.provider = config.ai.provider || 'opencode';
    this.maxTokens = config.ai.maxTokens || 4096;
    this.freeModels = [
      'minimax-m3.1-flash-free',
      'beam-free',
      'big-pickle',
      'deepseek-v4.1-flash-free',
      'iceman-free',
      'longcat-2.5-free',
      'glm-5.3-flash-free',
      'mimo-v2.6-flash-free',
      'flint-40b-free',
      'inkling-2-small-free',
      'nemotron-3.5-lightning-free',
    ];
    this.systemPrompt = `You are a reverse engineering assistant integrated into Supertool.
You have deep knowledge of binary analysis, malware analysis, debugging, unpacking,
PE format, x86/x64 assembly, memory forensics, and security research.
Available tools in this toolkit: x64dbg, capa, DIE, FLOSS, pe-sieve, hollows_hunter,
NoVmp, Themida SDK, VMProtect, System Informer, FiveM offset dumper.
Answer technically and concisely. Suggest specific tools from the toolkit when relevant.`;
    this._serviceCache = null;
    this._serviceCacheTime = 0;
  }

  discoverService() {
    const now = Date.now();
    if (this._serviceCache && (now - this._serviceCacheTime) < 5000) {
      return this._serviceCache;
    }

    const home = os.homedir();
    const appdata = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
    const candidates = [
      path.join(home, '.local', 'state', 'opencode', 'service.json'),
      path.join(home, '.local', 'state', 'opencode', 'service-local.json'),
      path.join(appdata, 'ai.opencode.desktop.dev', 'opencode', 'service-local.json'),
      path.join(appdata, 'ai.opencode.desktop.dev', 'opencode', 'service.json'),
      path.join(appdata, 'opencode', 'service-local.json'),
      path.join(appdata, 'opencode', 'service.json'),
    ];

    for (const file of candidates) {
      try {
        const raw = fs.readFileSync(file, 'utf-8');
        const info = JSON.parse(raw);
        if (info.url && info.password) {
          this._serviceCache = info;
          this._serviceCacheTime = now;
          return info;
        }
      } catch {}
    }
    return null;
  }

  async checkAvailability() {
    const svc = this.discoverService();
    if (!svc) return { available: false, reason: 'OpenCode service not found — start the desktop app' };
    try {
      const alive = await this._probe(svc);
      if (alive) return { available: true, provider: 'opencode', model: this.model };
    } catch {}
    return { available: false, reason: 'OpenCode service not responding' };
  }

  _probe(svc) {
    return new Promise((resolve) => {
      const urlObj = new URL(svc.url);
      const transport = urlObj.protocol === 'https:' ? https : http;
      const auth = Buffer.from('opencode:' + svc.password).toString('base64');
      const req = transport.request({
        hostname: urlObj.hostname,
        port: urlObj.port,
        path: '/',
        method: 'GET',
        headers: { 'Authorization': 'Basic ' + auth },
        timeout: 3000,
        rejectUnauthorized: false
      }, (res) => {
        let d = '';
        res.on('data', c => d += c);
        res.on('end', () => resolve(res.statusCode === 200));
      });
      req.on('error', () => resolve(false));
      req.on('timeout', () => { req.destroy(); resolve(false); });
      req.end();
    });
  }

  async query(prompt, filePath = null) {
    let userMessage = prompt;
    if (filePath) userMessage = this.buildFilePrompt(filePath, prompt);

    const fullPrompt = this.systemPrompt + '\n\n' + userMessage;

    const svc = this.discoverService();
    if (svc) {
      const tried = new Set();
      tried.add(this.model);
      try {
        return await this._queryLocal(svc, fullPrompt);
      } catch (e) {
        if (e.message && e.message.includes('rate_limit')) {
          for (const fallback of this.freeModels) {
            if (tried.has(fallback)) continue;
            tried.add(fallback);
            try { return await this._queryLocal(svc, fullPrompt, fallback); } catch {}
          }
        }
        throw e;
      }
    }

    throw new Error('OpenCode not running. Start the OpenCode desktop app to use AI.');
  }

  _queryLocal(svc, prompt, overrideModel = null) {
    const payload = { prompt };
    const modelId = overrideModel || this.model;
    payload.model = { providerID: this.provider, id: modelId };
    const body = JSON.stringify(payload);

    return new Promise((resolve, reject) => {
      const urlObj = new URL(svc.url + '/api/experimental/generate/text');
      const transport = urlObj.protocol === 'https:' ? https : http;
      const auth = Buffer.from('opencode:' + svc.password).toString('base64');

      const req = transport.request({
        hostname: urlObj.hostname,
        port: urlObj.port,
        path: urlObj.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Basic ' + auth,
          'Content-Length': Buffer.byteLength(body)
        },
        timeout: 120000,
        rejectUnauthorized: false
      }, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const json = JSON.parse(data);
            if (json.data && json.data.text) {
              resolve(json.data.text);
            } else if (json._tag === 'ProviderRequestError' && json.reason === 'rate_limit') {
              reject(new Error('rate_limit: ' + (json.message || 'Free usage limit reached')));
            } else if (json._tag || json.error || json.message) {
              reject(new Error(json.message || json.error || json._tag));
            } else {
              reject(new Error('Unexpected response from OpenCode service'));
            }
          } catch (e) {
            reject(new Error('Failed to parse OpenCode response: ' + data.slice(0, 200)));
          }
        });
      });

      req.on('error', reject);
      req.on('timeout', () => { req.destroy(); reject(new Error('Request timed out')); });
      req.write(body);
      req.end();
    });
  }

  buildFilePrompt(filePath, prompt) {
    try {
      const stats = fs.statSync(filePath);
      const ext = path.extname(filePath).toLowerCase();
      const name = path.basename(filePath);
      const sizeKB = (stats.size / 1024).toFixed(1);

      let analysis = `Analyze this file:\n`;
      analysis += `File: ${name}\n`;
      analysis += `Extension: ${ext}\n`;
      analysis += `Size: ${sizeKB} KB\n`;
      analysis += `Path: ${filePath}\n\n`;

      if (ext === '.exe' || ext === '.dll' || ext === '.sys') {
        const buf = Buffer.alloc(512);
        const fd = fs.openSync(filePath, 'r');
        fs.readSync(fd, buf, 0, 512, 0);
        fs.closeSync(fd);

        if (buf[0] === 0x4D && buf[1] === 0x5A) {
          const peOffset = buf.readUInt32LE(0x3C);
          analysis += `PE Header offset: 0x${peOffset.toString(16)}\n`;
          if (peOffset < 480) {
            const machine = buf.readUInt16LE(peOffset + 4);
            analysis += `Machine: 0x${machine.toString(16)} (${machine === 0x8664 ? 'x64' : machine === 0x14c ? 'x86' : 'other'})\n`;
            const sections = buf.readUInt16LE(peOffset + 6);
            analysis += `Sections: ${sections}\n`;
          }
        }
      }

      if (prompt) analysis += `\nUser question: ${prompt}`;
      else analysis += `\nProvide: file type, use case, recommended Supertool tools, security notes.`;

      return analysis;
    } catch (e) {
      return prompt || `Analyze file at: ${filePath}`;
    }
  }
}

module.exports = SupertoolAI;
