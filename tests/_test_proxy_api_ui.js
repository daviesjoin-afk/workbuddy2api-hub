/* UI contract tests for API-extracted dynamic proxy slots.
 * Run with Node: node tests/_test_proxy_api_ui.js
 */
'use strict';

const assert = require('assert');
const {dashboardScript} = require('./_dashboard_source.js');
const dom = require('./_dom_stub.js');

const script = dashboardScript();
const SECRET = 'nuuhAXMxGQxCrzzI';
const API_URL = 'http://api.91http.com/v1/get-ip?trade_no=B989605287414&secret=' + SECRET + '&num=1&protocol=1&format=text&sep=1&filter=1&pw=1';
const EXTRACTED_PASS = 'extpass998';
const EXTRACTED_URL = 'http://extuser:' + EXTRACTED_PASS + '@122.224.1.2:18080';

const toasts = [];
let mockSlots = [
  {
    id: 'slot-1',
    name: '91HTTP',
    label: '91HTTP',
    url: EXTRACTED_URL,
    api_url: API_URL,
    api_ttl: 300,
    api_protocol: '',
    api_refreshed_at: 1700000000,
    api_expires_at: 1700000300,
    api_error: '',
    is_api: true,
    enabled: true,
    max_accounts: 1,
    bound: 1,
    ip: '122.224.1.2',
    health_status: 'unhealthy',
    health_fails: 2,
    health_checked_at: 1700000100,
    health_error: 'old exit refused',
  },
];
let nextTestProbe = {
  ok: true,
  health_status: 'healthy',
  health_fails: 0,
  health_checked_at: 1700000600,
  health_error: '',
  error: '',
};

dom.installDom({
  fetch: (url, init) => {
    const target = String(url);
    const body = init && init.body ? JSON.parse(init.body) : null;
    if(target === '/proxy/slots/refresh'){
      const rotated = {
        ...mockSlots[0],
        url: 'http://newuser:newpass@122.224.3.4:19090',
        ip: '122.224.3.4',
        country: '中国',
        ip_type: 'residential',
        api_refreshed_at: 1700000400,
        api_expires_at: 1700000700,
        api_error: '',
        health_status: 'healthy',
        health_fails: 0,
        health_checked_at: 1700000500,
        health_error: '',
      };
      const payload = {
        ok: true,
        id: body.id,
        url: rotated.url,
        exit_ip: rotated.ip,
        country: rotated.country,
        ip_type: rotated.ip_type,
        slot: rotated,
      };
      return Promise.resolve({
        status: 200, ok: true,
        json: () => Promise.resolve(payload),
        text: () => Promise.resolve(JSON.stringify(payload)),
      });
    }
    if(target === '/proxy/slots/test'){
      const tested = {
        ...mockSlots[0],
        health_status: nextTestProbe.health_status,
        health_fails: nextTestProbe.health_fails,
        health_checked_at: nextTestProbe.health_checked_at,
        health_error: nextTestProbe.health_error,
      };
      const payload = {
        ok: nextTestProbe.ok,
        id: body.id,
        url: tested.url,
        exit_ip: tested.ip,
        latency_ms: 12,
        error: nextTestProbe.error,
        slot: tested,
      };
      return Promise.resolve({
        status: 200, ok: true,
        json: () => Promise.resolve(payload),
        text: () => Promise.resolve(JSON.stringify(payload)),
      });
    }
    return Promise.resolve({
      status: 200, ok: true,
      json: () => Promise.resolve({slots: mockSlots}),
      text: () => Promise.resolve(JSON.stringify({slots: mockSlots})),
    });
  },
});

const api = new Function(script + `
  toast = function(msg, kind){ global.__toasts.push([msg, kind]); };
  loadAccounts = async function(){};
  return {
    setSlots: s => { PROXY_SLOTS = s; },
    getSlots: () => PROXY_SLOTS,
    renderProxySlots,
    onSlotAddressInput,
    slotPayload,
    toggleProxyCredsMask,
    refreshProxySlot,
    testProxySlot,
    isProxyApiUrl,
    maskProxyApiUrl,
    translate: s => window.WB_I18N.translate(s),
    translateHant: s => window.WB_I18N.translateHant(s),
  };
`)();
global.__toasts = toasts;

(async () => {
  // 1. URL detection & secret masking
  assert.strictEqual(api.isProxyApiUrl(API_URL), true);
  assert.strictEqual(api.isProxyApiUrl('http://user:pass@1.2.3.4:8080'), false);
  const masked = api.maskProxyApiUrl(API_URL);
  assert.ok(!masked.includes(SECRET), 'secret must be masked in api url');
  assert.ok(masked.includes('secret=****'), 'secret placeholder expected');

  // 2. Render masks both API secret and extracted proxy password by default
  api.setSlots(JSON.parse(JSON.stringify(mockSlots)));
  api.renderProxySlots();
  const html = dom.byId('slotList').innerHTML;
  assert.ok(!html.includes(SECRET), 'api secret leaked in rendered html');
  assert.ok(!html.includes(EXTRACTED_PASS), 'extracted proxy password leaked in rendered html');
  assert.ok(html.includes('API 动态'), 'API dynamic badge expected');
  assert.ok(html.includes('换 IP'), 'rotate IP button expected');
  assert.ok(html.includes('显示代理密码'), 'toggle password button expected');

  // slotPayload retains full unmasked api_url and url
  const pl = api.slotPayload();
  assert.strictEqual(pl[0].api_url, API_URL);
  assert.strictEqual(pl[0].url, EXTRACTED_URL);
  assert.strictEqual(pl[0].api_ttl, 300);

  // Toggling mask reveals both secrets
  api.toggleProxyCredsMask();
  const revealed = dom.byId('slotList').innerHTML;
  assert.ok(revealed.includes(SECRET), 'api secret visible when unmasked');
  assert.ok(revealed.includes(EXTRACTED_PASS), 'proxy pass visible when unmasked');
  api.toggleProxyCredsMask();

  // 3. Pasting API URL into a new static row auto-promotes it to API mode
  api.setSlots([{id: '', name: '', url: '', enabled: true, max_accounts: 0, bound: 0}]);
  api.onSlotAddressInput(0, API_URL);
  const promoted = api.getSlots()[0];
  assert.strictEqual(promoted.is_api, true);
  assert.strictEqual(promoted.api_url, API_URL);
  assert.strictEqual(promoted.url, '');
  assert.strictEqual(promoted.api_ttl, 300);

  // 4. refreshProxySlot updates row state & shows toast
  api.setSlots(JSON.parse(JSON.stringify(mockSlots)));
  await api.refreshProxySlot(0, null);
  assert.strictEqual(api.getSlots()[0].ip, '122.224.3.4');
  assert.strictEqual(api.getSlots()[0].url, 'http://newuser:newpass@122.224.3.4:19090');
  assert.strictEqual(api.getSlots()[0].health_status, 'healthy');
  assert.strictEqual(api.getSlots()[0].health_fails, 0);
  assert.strictEqual(api.getSlots()[0].health_checked_at, 1700000500);
  assert.strictEqual(api.getSlots()[0].health_error, '');
  const refreshedHtml = dom.byId('slotList').innerHTML;
  assert.ok(refreshedHtml.includes('正常'), 'healthy badge should render after refresh');
  assert.ok(!refreshedHtml.includes('异常'), 'stale unhealthy badge should disappear after refresh');
  assert.ok(toasts.some(([m, k]) => k === 'ok' && m.includes('122.224.3.4')));

  // Test button also applies the health fields returned by the backend.
  api.setSlots(JSON.parse(JSON.stringify(mockSlots)));
  await api.testProxySlot(0, null);
  assert.strictEqual(api.getSlots()[0].health_status, 'healthy');
  assert.strictEqual(api.getSlots()[0].health_error, '');
  assert.ok(dom.byId('slotList').innerHTML.includes('正常'));
  assert.ok(!dom.byId('slotList').innerHTML.includes('异常'));

  nextTestProbe = {
    ok: false,
    health_status: 'unhealthy',
    health_fails: 2,
    health_checked_at: 1700000700,
    health_error: 'probe failed',
    error: 'probe failed',
  };
  api.setSlots([{
    ...mockSlots[0],
    health_status: 'healthy',
    health_fails: 0,
    health_checked_at: 1700000500,
    health_error: '',
  }]);
  await api.testProxySlot(0, null);
  assert.strictEqual(api.getSlots()[0].health_status, 'unhealthy');
  assert.strictEqual(api.getSlots()[0].health_fails, 2);
  assert.strictEqual(api.getSlots()[0].health_error, 'probe failed');
  assert.ok(dom.byId('slotList').innerHTML.includes('异常'));
  assert.ok(!dom.byId('slotList').innerHTML.includes('正常'));

  // 5. i18n keys exist
  assert.strictEqual(api.translate('API 动态'), 'API dynamic');
  assert.strictEqual(api.translate('换 IP'), 'Rotate IP');
  assert.strictEqual(api.translateHant('API 动态'), 'API 動態');
  assert.strictEqual(api.translateHant('换 IP'), '換 IP');

  console.log('proxy api ui assertions passed');
})().catch(err => { console.error(err); process.exit(1); });
