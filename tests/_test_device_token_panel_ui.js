/* 外部设备令牌可视化：设置页状态卡 + 一键清推送 + 401 说明 + 账号详情弹窗自检。
 *
 * Run with Node: node tests/_test_device_token_panel_ui.js
 */
'use strict';

const assert = require('assert');
const {dashboardHtml, dashboardScript} = require('./_dashboard_source.js');
const dom = require('./_dom_stub.js');

const html = dashboardHtml();
assert(html.includes('id="setDeviceTokenBadges"'), 'missing #setDeviceTokenBadges');
assert(html.includes('id="setDeviceTokenNotice"'), 'missing #setDeviceTokenNotice');
assert(html.includes('docs/DEVICE-TOKEN.md'), 'missing docs/DEVICE-TOKEN.md link in notice');
assert(html.includes('id="btnCopyDeviceTokenCurl"'), 'missing #btnCopyDeviceTokenCurl');
assert(html.includes('id="btnClearDeviceTokenPushes"'), 'missing #btnClearDeviceTokenPushes');
assert(html.includes('id="a2EditDeviceTokenBox"'), 'missing #a2EditDeviceTokenBox');
assert(html.includes('id="a2EditDevTokBadge"'), 'missing #a2EditDevTokBadge');
assert(html.includes('id="a2EditDevTokSummary"'), 'missing #a2EditDevTokSummary');
assert(html.includes('id="a2EditDevTokClearBtn"'), 'missing #a2EditDevTokClearBtn');

const script = dashboardScript();
const calls = [];
const copied = [];
const toasts = [];
let confirmResult = true;

dom.installDom({
  confirm: () => confirmResult,
  fetch: (url, opts) => {
    const target = String(url);
    const method = (opts && opts.method) || 'GET';
    calls.push({url: target, method});
    if (target === '/settings/device-token?all=1' && method === 'DELETE') {
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          device_token_status: {
            source: 'none', mode: 'none', configured_file: '', loaded: false,
            ready: false, stale: false, length: 0, token_prefix: '',
            updated_at: 0, expires_at: 0, pushed_accounts: 0, intl_enabled: false, cached_at: 0,
          },
        }),
      });
    }
    if (target === '/settings/device-token/accounts/acct-1' && method === 'GET') {
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({
          uid: 'acct-1', realm: 'cn', product: 'workbuddy',
          allowed: true, blocked_reason: '', effective_source: 'account_push',
          ready: true, stale: false, length: 1222, token_prefix: 'v3:abc...',
          updated_at: 1760000000, expires_at: 1760000600,
          has_account_push: true, has_account_saved: false,
          hint: '命中按号 HTTP 推送（1222 字节）',
        }),
      });
    }
    if (target === '/settings/device-token/accounts/acct-1' && method === 'DELETE') {
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          device_token_status: {
            source: 'none', mode: 'none', configured_file: '', loaded: false,
            ready: false, stale: false, length: 0, token_prefix: '',
            updated_at: 0, expires_at: 0, pushed_accounts: 0, intl_enabled: false, cached_at: 0,
          },
        }),
      });
    }
    return Promise.resolve({ok: true, status: 200, json: async () => ({})});
  },
});

global.location = {origin: 'http://127.0.0.1:8788'};
global.navigator = {clipboard: {writeText: async v => { copied.push(String(v)); }}};

const api = new Function(script + `
  toast = function(msg, kind){ global.__dtToasts.push([msg, kind]); };
  window.toast = toast;
  window.authHeaders = function(){ return {'X-Panel-Token': 'sess-ok'}; };
  return {
    applyDeviceTokenStatus: applyDeviceTokenStatus,
    copyDeviceTokenCurl: copyDeviceTokenCurl,
    clearAllDeviceTokenPushes: clearAllDeviceTokenPushes,
    a2RenderAccountDeviceToken: window.a2RenderAccountDeviceToken,
    a2CheckAccountDeviceToken: window.a2CheckAccountDeviceToken,
    a2CopyAccountDeviceTokenCurl: window.a2CopyAccountDeviceTokenCurl,
    a2ClearAccountDeviceToken: window.a2ClearAccountDeviceToken,
  };
`)();
global.__dtToasts = toasts;

const byId = id => dom.byId(id);

(async () => {
  // 1. Settings badges & clear button visibility for push mode
  api.applyDeviceTokenStatus({
    source: 'push', mode: 'push', configured_file: '', loaded: true,
    ready: true, stale: false, length: 1222, token_prefix: 'v3:abc...',
    updated_at: 1760000000, expires_at: 1760000600, pushed_accounts: 2,
    intl_enabled: false, cached_at: 1760000000,
  });
  assert(byId('setDeviceTokenBadges').innerHTML.includes('已就绪'));
  assert(byId('setDeviceTokenBadges').innerHTML.includes('HTTP 推送'));
  assert(byId('setDeviceTokenBadges').innerHTML.includes('v3:abc... (1222B)'));
  assert(byId('setDeviceTokenBadges').innerHTML.includes('按号推送：2'));
  assert(byId('setDeviceTokenBadges').innerHTML.includes('国际版：默认关闭'));
  assert.strictEqual(byId('btnClearDeviceTokenPushes').hidden, false);

  // 2. Copy placeholder curl (never real secret)
  await api.copyDeviceTokenCurl();
  assert.strictEqual(copied.length, 1);
  assert(copied[0].includes('/settings/device-token'));
  assert(copied[0].includes('<API_KEY>'));
  assert(!copied[0].includes('sess-ok'));

  // 3. Clear all pushes calls DELETE /settings/device-token?all=1 and hides clear btn
  await api.clearAllDeviceTokenPushes({});
  assert(calls.some(c => c.method === 'DELETE' && c.url === '/settings/device-token?all=1'));
  assert.strictEqual(byId('btnClearDeviceTokenPushes').hidden, true);

  // 4. Account detail rendering across states
  api.a2RenderAccountDeviceToken({
    allowed: true, blocked_reason: '', effective_source: 'none',
    ready: false, stale: false, length: 0, token_prefix: '', expires_at: 0,
    has_account_push: false, hint: 'CLI 2.192.0 起发送 X-Device-Token',
  });
  assert.strictEqual(byId('a2EditDevTokBadge').textContent, '未配置');
  assert(byId('a2EditDevTokSummary').textContent.includes('CLI 2.192.0'));
  assert.strictEqual(byId('a2EditDevTokClearBtn').hidden, true);

  api.a2RenderAccountDeviceToken({
    allowed: false, blocked_reason: 'intl_disabled', effective_source: 'none',
    ready: false, stale: false, length: 0, token_prefix: '', expires_at: 0,
    has_account_push: false, hint: '国际版默认关闭',
  });
  assert.strictEqual(byId('a2EditDevTokBadge').textContent, '国际版默认关');

  api.a2RenderAccountDeviceToken({
    allowed: true, blocked_reason: '', effective_source: 'directory',
    ready: false, stale: false, length: 0, token_prefix: '', expires_at: 0,
    has_account_push: false, hint: '未找到文件',
  });
  assert.strictEqual(byId('a2EditDevTokBadge').textContent, '未就绪');
  assert(byId('a2EditDevTokSummary').textContent.includes('按号目录'));

  // 5. Account detail check, copy curl, and clear per-account push
  document.getElementById('a2EditUid').value = 'acct-1';
  await api.a2CheckAccountDeviceToken('acct-1');
  assert.strictEqual(byId('a2EditDevTokBadge').textContent, '已就绪');
  assert(byId('a2EditDevTokSummary').textContent.includes('v3:abc... (1222B)'));
  assert.strictEqual(byId('a2EditDevTokClearBtn').hidden, false);

  await api.a2CopyAccountDeviceTokenCurl();
  assert(copied[1].includes('/settings/device-token/accounts/acct-1'));
  assert(copied[1].includes('<API_KEY>'));

  await api.a2ClearAccountDeviceToken({});
  assert(calls.some(c => c.method === 'DELETE' && c.url === '/settings/device-token/accounts/acct-1'));

  console.log('device token panel UI assertions passed (18 checks)');
})().catch(err => {
  console.error(err);
  process.exit(1);
});
