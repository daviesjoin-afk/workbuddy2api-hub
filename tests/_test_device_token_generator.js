#!/usr/bin/env node
'use strict';
const assert = require('node:assert');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const SCRIPT = path.join(ROOT, 'scripts', 'device-token', 'generate.cjs');
const mod = require(SCRIPT);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wb-device-token-gen-'));
let checks = 0;

function check(name, fn) {
  fn();
  checks++;
  console.log('[PASS] ' + name);
}

function write(rel, text) {
  const full = path.join(tmp, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, text);
  return full;
}

function cleanEnv(extra) {
  const env = { ...process.env };
  for (const key of ['WB_TURING_CLIENT', 'WB_TURING_SDK_DIR', 'WB_TURING_CHANNEL',
    'WB_TURING_PRODUCT', 'WB_TURING_VERSION', 'WB_TURING_PRODUCT']) {
    delete env[key];
  }
  return { ...env, ...(extra || {}) };
}

function runSync(args, extraEnv) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: ROOT,
    env: cleanEnv(extraEnv),
    encoding: 'utf8',
    timeout: 30000,
  });
}

function runAsync(args, extraEnv) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], {
      cwd: ROOT,
      env: cleanEnv(extraEnv),
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

const classicFake = [
  "'use strict';",
  "const fs = require('node:fs');",
  'module.exports = {',
  '  isSupported: () => true,',
  '  configure: (...args) => {',
  "    fs.writeFileSync(process.env.CAPTURE, JSON.stringify({",
  "      channel: args[0], productType: typeof args[1], product: args[1] === undefined ? null : args[1],",
  "      versionType: typeof args[2], version: args[2] === undefined ? null : args[2]",
  '    }));',
  '  },',
  '  fetchDeviceToken: async (options) => {',
  "    fs.writeFileSync(process.env.FETCH_CAPTURE, JSON.stringify(options));",
  "    return process.env.RETURN_TOKEN || 'v3:fake-classic-token';",
  '  },',
  '};',
  '',
].join('\n');

const shieldFake = [
  "'use strict';",
  "const fs = require('node:fs');",
  'module.exports = {',
  '  initialize: async (config) => {',
  "    fs.writeFileSync(process.env.CAPTURE, JSON.stringify(config));",
  '  },',
  '  fetchRiskDetect: async (...args) => {',
  "    fs.writeFileSync(process.env.FETCH_CAPTURE, JSON.stringify(args));",
  "    const token = process.env.RETURN_TOKEN || 'v3:fake-vscode-token';",
  '    return process.env.SHIELD_STRING === "1" ? token : { token };',
  '  },',
  '};',
  '',
].join('\n');

const shieldRawFake = [
  "'use strict';",
  "const fs = require('node:fs');",
  'module.exports = {',
  '  initialize: async (config) => {',
  "    fs.writeFileSync(process.env.CAPTURE, JSON.stringify(config));",
  '  },',
  '  syncFetchRiskDetect: (...args) => {',
  "    fs.writeFileSync(process.env.FETCH_CAPTURE, JSON.stringify(args));",
  "    return { token: process.env.RETURN_TOKEN || 'v3:fake-vscode-raw-token' };",
  '  },',
  '};',
  '',
].join('\n');

async function main() {
  const fakeClassic = write('fake-classic/index.cjs', classicFake);
  const classicDir = path.dirname(fakeClassic);
  const fakeShield = write('fake-shield/index.cjs', shieldFake);
  const shieldDir = path.dirname(fakeShield);
  const fakeShieldRaw = write('fake-shield-raw/index.cjs', shieldRawFake);
  const shieldRawDir = path.dirname(fakeShieldRaw);

  check('client presets pin official CN channels and product parameters', () => {
    assert.strictEqual(mod.CLIENT_PRESETS.workbuddy.channel, '109144');
    assert.strictEqual(mod.CLIENT_PRESETS.workbuddy.product, 'WorkBuddy');
    assert.strictEqual(mod.CLIENT_PRESETS.workbuddy.version, '5.13.2');
    assert.strictEqual(mod.CLIENT_PRESETS.cli.channel, '109137');
    assert.strictEqual(mod.CLIENT_PRESETS.cli.product, undefined);
    assert.strictEqual(mod.CLIENT_PRESETS.cli.version, undefined);
    assert.strictEqual(mod.CLIENT_PRESETS.vscode.channel, '109137');
    assert.strictEqual(mod.CLIENT_PRESETS.vscode.product, 'CodeBuddy');
    assert.strictEqual(mod.CLIENT_PRESETS.vscode.version, '5.1.46889733');
  });

  check('help lists all three clients and exits zero', () => {
    const res = runSync(['--help'], {});
    assert.strictEqual(res.status, 0);
    assert(res.stdout.includes('--client <workbuddy|cli|vscode>'));
    assert(res.stdout.includes('WorkBuddy'));
    assert(res.stdout.includes('109137'));
  });

  check('WorkBuddy default calls configure(109144, WorkBuddy, 5.13.2) and never logs token', () => {
    const out = path.join(tmp, 'out-wb.txt');
    const cap = path.join(tmp, 'cap-wb.json');
    const fetchCap = path.join(tmp, 'fetch-wb.json');
    const token = 'v3:FAKE_WORKBUDDY_TOKEN_FOR_TEST';
    const res = runSync(['--sdk', classicDir, '--out', out], {
      CAPTURE: cap, FETCH_CAPTURE: fetchCap, RETURN_TOKEN: token,
    });
    assert.strictEqual(res.status, 0, res.stderr);
    const captured = JSON.parse(fs.readFileSync(cap, 'utf8'));
    assert.deepStrictEqual(captured, {
      channel: 109144, productType: 'string', product: 'WorkBuddy',
      versionType: 'string', version: '5.13.2',
    });
    const fetchOptions = JSON.parse(fs.readFileSync(fetchCap, 'utf8'));
    assert.strictEqual(fetchOptions.includesDeviceInfo, true);
    assert.strictEqual(fetchOptions.usingCachedMessage, true);
    assert.strictEqual(fs.readFileSync(out, 'utf8').trim(), token);
    assert(res.stdout.includes('client=workbuddy'));
    assert(res.stdout.includes('len=' + token.length));
    assert(!res.stdout.includes(token));
  });

  check('CLI leaves product/version undefined and uses channel 109137', () => {
    const out = path.join(tmp, 'out-cli.txt');
    const cap = path.join(tmp, 'cap-cli.json');
    const fetchCap = path.join(tmp, 'fetch-cli.json');
    const token = 'v3:FAKE_CLI_TOKEN_FOR_TEST';
    const res = runSync(['--client', 'cli', '--sdk', classicDir, '--out', out], {
      CAPTURE: cap, FETCH_CAPTURE: fetchCap, RETURN_TOKEN: token,
    });
    assert.strictEqual(res.status, 0, res.stderr);
    const captured = JSON.parse(fs.readFileSync(cap, 'utf8'));
    assert.strictEqual(captured.channel, 109137);
    assert.strictEqual(captured.productType, 'undefined');
    assert.strictEqual(captured.versionType, 'undefined');
    assert.strictEqual(fs.readFileSync(out, 'utf8').trim(), token);
    assert(res.stdout.includes('client=cli'));
    assert(!res.stdout.includes(token));
  });

  check('VSCode calls initialize + fetchRiskDetect(true, true) with CodeBuddy 5.1.46889733', () => {
    const out = path.join(tmp, 'out-vs.txt');
    const cap = path.join(tmp, 'cap-vs.json');
    const fetchCap = path.join(tmp, 'fetch-vs.json');
    const token = 'v3:FAKE_VSCODE_TOKEN_FOR_TEST';
    const res = runSync(['--client', 'vscode', '--sdk', shieldDir, '--out', out], {
      CAPTURE: cap, FETCH_CAPTURE: fetchCap, RETURN_TOKEN: token,
    });
    assert.strictEqual(res.status, 0, res.stderr);
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(cap, 'utf8')), {
      channelId: 109137, productName: 'CodeBuddy',
      productVersion: '5.1.46889733', enableKeyChainStorage: false,
    });
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(fetchCap, 'utf8')), [true, true]);
    assert.strictEqual(fs.readFileSync(out, 'utf8').trim(), token);
    assert(res.stdout.includes('client=vscode'));
    assert(!res.stdout.includes(token));
  });

  check('VSCode accepts a plain string result as well as {token}', () => {
    const out = path.join(tmp, 'out-vs-string.txt');
    const token = 'v3:FAKE_VSCODE_STRING_TOKEN';
    const res = runSync(['--client', 'vscode', '--sdk', shieldDir, '--out', out], {
      CAPTURE: path.join(tmp, 'cap-vs2.json'),
      FETCH_CAPTURE: path.join(tmp, 'fetch-vs2.json'),
      RETURN_TOKEN: token, SHIELD_STRING: '1',
    });
    assert.strictEqual(res.status, 0, res.stderr);
    assert.strictEqual(fs.readFileSync(out, 'utf8').trim(), token);
  });

  check('VSCode raw addon API syncFetchRiskDetect is supported', () => {
    const out = path.join(tmp, 'out-vs-raw.txt');
    const cap = path.join(tmp, 'cap-vs-raw.json');
    const token = 'v3:FAKE_VSCODE_RAW_TOKEN';
    const res = runSync(['--client', 'vscode', '--sdk', shieldRawDir, '--out', out], {
      CAPTURE: cap, FETCH_CAPTURE: path.join(tmp, 'fetch-vs-raw.json'), RETURN_TOKEN: token,
    });
    assert.strictEqual(res.status, 0, res.stderr);
    assert.strictEqual(fs.readFileSync(out, 'utf8').trim(), token);
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(cap, 'utf8')).channelId, 109137);
  });

  check('invalid SDK token fails without writing output or leaking it', () => {
    const out = path.join(tmp, 'out-bad.txt');
    const bad = 'v3:bad token with spaces';
    const res = runSync(['--client', 'cli', '--sdk', classicDir, '--out', out], {
      CAPTURE: path.join(tmp, 'cap-bad.json'),
      FETCH_CAPTURE: path.join(tmp, 'fetch-bad.json'),
      RETURN_TOKEN: bad,
    });
    assert.notStrictEqual(res.status, 0);
    assert(res.stderr.includes('invalid token'));
    assert(!fs.existsSync(out));
    assert(!res.stdout.includes(bad) && !res.stderr.includes(bad));
  });

  check('official CLI/VSCode directory layouts resolve known SDK candidates', () => {
    const cliPkg = path.join(tmp, 'cli-pkg');
    const cliNative = path.join(cliPkg, 'vendor', 'turing', 'win32-x64', 'turing_sdk.node');
    fs.mkdirSync(path.dirname(cliNative), { recursive: true });
    fs.writeFileSync(cliNative, '');
    assert(mod.sdkCandidates(cliPkg).includes(cliNative));
    const cliNativeDir = path.dirname(cliNative);
    assert(mod.sdkCandidates(cliNativeDir).includes(cliNative));

    const vsRoot = path.join(tmp, 'vscode-ext');
    const vsShield = path.join(vsRoot, 'native', 'turing-shield');
    const vsLib = path.join(vsShield, 'lib', 'index.js');
    fs.mkdirSync(path.dirname(vsLib), { recursive: true });
    fs.writeFileSync(vsLib, '');
    assert(mod.sdkCandidates(vsShield).includes(vsLib));
    assert(mod.sdkCandidates(vsRoot).includes(vsLib));
  });

  await (async () => {
    let received = null;
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        received = { method: req.method, url: req.url, auth: req.headers.authorization, body };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = server.address().port;
      const token = 'v3:FAKE_PUSH_TOKEN_FOR_TEST';
      const res = await runAsync([
        '--client', 'cli', '--sdk', classicDir, '--uid', 'acct-1', '--ttl', '600',
        '--push', 'http://127.0.0.1:' + port, '--api-key', 'test-api-key',
      ], {
        CAPTURE: path.join(tmp, 'cap-push.json'),
        FETCH_CAPTURE: path.join(tmp, 'fetch-push.json'),
        RETURN_TOKEN: token,
      });
      assert.strictEqual(res.code, 0, res.stderr);
      assert.strictEqual(received.method, 'PUT');
      assert.strictEqual(received.url, '/settings/device-token/accounts/acct-1');
      assert.strictEqual(received.auth, 'Bearer test-api-key');
      assert.deepStrictEqual(JSON.parse(received.body), { token, ttl_seconds: 600 });
      assert(res.stdout.includes('push:acct-1'));
      assert(!res.stdout.includes(token));
      checks++;
      console.log('[PASS] CLI push uses per-account endpoint with token, TTL and auth');
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  })();

  console.log('PASS ' + checks + ' checks');
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exitCode = 1;
}).finally(() => {
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_err) {}
});
