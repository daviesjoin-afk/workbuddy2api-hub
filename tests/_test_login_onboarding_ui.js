/* UI contract tests for default login outbound identity & warm-up deprioritization.
 * Run with Node: node tests/_test_login_onboarding_ui.js
 */
'use strict';

const assert = require('assert');
const {dashboardHtml, dashboardScript} = require('./_dashboard_source.js');
const dom = require('./_dom_stub.js');

const html = dashboardHtml();
const script = dashboardScript();

const posted = [];
const toasts = [];
let pollPayload = {status: 'pending', message: 'waiting'};

dom.installDom({
  fetch: (url, init) => {
    const target = String(url);
    const body = init && init.body ? JSON.parse(init.body) : null;
    if(init && init.method === 'POST'){
      posted.push({url: target, body});
    }
    let payload = {current: 'cn', accounts: [], slots: [], data: [], results: [], byAccount: []};
    if(target === '/settings'){
      payload = {
        panel_password_is_default: false,
        api_keys: [],
        deleted_api_keys: [],
        limits: {},
        default_login_products: {cn: 'vscode', intl: 'cli'},
        login_warmup_minutes: 360,
        auto_switch_product: true,
        auto_switch_products: ['vscode', 'cli'],
        identity: {private_data: 'true'},
        version: 'v2.8.9',
      };
    } else if(target === '/settings/save'){
      payload = {
        ok: true,
        default_login_products: body.default_login_products,
        login_warmup_minutes: body.login_warmup_minutes,
      };
    } else if(target === '/accounts/login/start'){
      payload = {
        state: 'st-ui-1',
        authUrl: 'https://copilot.tencent.com/auth?state=st-ui-1',
        realm: body.realm || 'cn',
        platform: 'CLI',
        proxySlot: '',
        proxy: '',
      };
    } else if(target.indexOf('/accounts/login/poll') === 0){
      payload = pollPayload;
    } else if(target === '/pricing'){
      payload = {models: 0, policies: 0, current: {}};
    }
    return Promise.resolve({
      status: 200,
      ok: true,
      json: () => Promise.resolve(payload),
      text: () => Promise.resolve(JSON.stringify(payload)),
    });
  },
});

const realLog = console.log;
console.log = () => {};
const api = new Function(script + `
  toast = function(msg, kind){ global.__toasts.push([msg, kind]); };
  wbConfirm = async function(msg){ return global.__wbConfirm ? global.__wbConfirm(msg) : true; };
  offerCnTasksAfterImport = async function(){ global.__offerCalls += 1; };
  loadAccounts = async function(){};
  return {
    loadSettings,
    saveLoginOnboarding,
    openLoginModal,
    triggerLoginForSelectedRealm,
    pollLogin,
    clearAccountWarmup,
    setLoginState: s => { loginState = s; },
    stopLoginTimer: () => { if(loginTimer){ clearInterval(loginTimer); loginTimer = null; } },
    translate: s => window.WB_I18N.translate(s),
    translateHant: s => window.WB_I18N.translateHant(s),
  };
`)();
global.__toasts = toasts;
global.__offerCalls = 0;

(async () => {
  // 1. loadSettings populates defaults and warm-up badge.
  await api.loadSettings(true);
  await new Promise(resolve => process.nextTick(resolve));
  assert.strictEqual(dom.byId('setDefaultLoginProdCn').value, 'vscode');
  assert.strictEqual(dom.byId('setDefaultLoginProdIntl').value, 'cli');
  assert.strictEqual(dom.byId('setLoginWarmupMinutes').value, '360');
  assert.strictEqual(dom.byId('setLoginOnboardingState').textContent, '(预热后置)');

  // 2. saveLoginOnboarding posts expected payload and updates badge back to default.
  dom.byId('setDefaultLoginProdCn').value = 'workbuddy';
  dom.byId('setDefaultLoginProdIntl').value = 'workbuddy';
  dom.byId('setLoginWarmupMinutes').value = '0';
  posted.length = 0;
  await api.saveLoginOnboarding(null);
  assert.strictEqual(posted.length, 1);
  assert.strictEqual(posted[0].url, '/settings/save');
  assert.deepStrictEqual(posted[0].body, {
    default_login_products: {cn: 'workbuddy', intl: 'workbuddy'},
    login_warmup_minutes: 0,
  });
  assert.strictEqual(dom.byId('setLoginOnboardingState').textContent, '(默认 WB)');

  // 3. Invalid warmup minutes rejected client-side without POST.
  dom.byId('setLoginWarmupMinutes').value = '99999';
  posted.length = 0;
  await api.saveLoginOnboarding(null);
  assert.strictEqual(posted.length, 0);

  // 4. Login modal resets selectors to "" (follow settings) and forwards per-login overrides.
  await api.openLoginModal('cn');
  assert.strictEqual(dom.byId('loginProduct').value, '');
  assert.strictEqual(dom.byId('loginWarmupMinutes').value, '');

  dom.byId('loginProduct').value = 'vscode';
  dom.byId('loginWarmupMinutes').value = '60';
  posted.length = 0;
  await api.triggerLoginForSelectedRealm();
  const startCall = posted.find(p => p.url === '/accounts/login/start');
  assert.ok(startCall);
  assert.strictEqual(startCall.body.product, 'vscode');
  assert.strictEqual(startCall.body.warmupMinutes, 60);

  // 5. pollLogin with warmupMinutes displays active warm-up text & skips offerCnTasksAfterImport.
  api.stopLoginTimer();
  await new Promise(resolve => process.nextTick(resolve));
  global.__offerCalls = 0;
  pollPayload = {
    status: 'ok',
    warmupMinutes: 60,
    account: {
      uid: 'u-ui-wm',
      nickname: 'WarmTester',
      realm: 'cn',
      product: 'vscode',
      enabled: true,
      tasksEnabled: true,
      warmingUp: true,
      warmupRemainingSeconds: 3600,
    },
  };
  api.setLoginState('st-ui-1');
  await api.pollLogin();
  const statusText = dom.byId('loginStatus').textContent;
  assert.ok(statusText.includes('WarmTester'), statusText);
  assert.ok(statusText.includes('[vscode]'), statusText);
  assert.ok(statusText.includes('低优先预热 60 分钟'), statusText);
  assert.strictEqual(global.__offerCalls, 0, 'warm-up login must not auto-offer CN tasks');

  // 6. clearAccountWarmup prompts via wbConfirm and respects cancel/confirm.
  let confirmResult = false;
  let confirmCalls = 0;
  global.__wbConfirm = async msg => { confirmCalls += 1; assert.ok(msg.includes('预热后置')); return confirmResult; };
  posted.length = 0;
  await api.clearAccountWarmup('u-ui-wm');
  assert.strictEqual(confirmCalls, 1);
  assert.strictEqual(posted.length, 0);

  confirmResult = true;
  await api.clearAccountWarmup('u-ui-wm');
  assert.strictEqual(confirmCalls, 2);
  assert.deepStrictEqual(posted, [{url: '/accounts/set', body: {uid: 'u-ui-wm', warmupUntil: 0}}]);
  assert.ok(!html.includes('无需手动启用'));

  // 7. No duplicate IDs & EN/Hant dictionary coverage.
  const markup = html.replace(/<script[\s\S]*?<\/script>/g, '');
  const ids = [...markup.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
  const dup = [...new Set(ids.filter((id, i) => ids.indexOf(id) !== i))];
  assert.deepStrictEqual(dup, [], 'duplicate ids: ' + dup.join(', '));

  const newStrings = [
    '新登默认出站身份与预热后置',
    '国内版默认身份',
    '国际版默认身份',
    'WorkBuddy 桌面端 (WB)',
    'VSCode 扩展 (VSC)',
    'CodeBuddy CLI (CLI)',
    '新登预热后置',
    '分钟（0 = 关闭）',
    '新登出站身份与预热后置：',
    '默认（新号按设置 / 重登保留原身份）',
    '跟随设置（新登预热后置）',
    '不预热（立即同优先级）',
    '预热 30 分钟（启用但低优先后置）',
    '预热 1 小时（启用但低优先后置）',
    '预热 6 小时（启用但低优先后置）',
    '预热 24 小时（启用但低优先后置）',
    '新登出站身份与预热后置已保存',
    '预热后置时长需为 0 到 10080 的整数分钟',
    '预热后置',
    '已解除预热后置，恢复同优先级',
    '确定立即解除该账号的预热后置并恢复同优先级？',
    '(默认 WB)',
    '(预热后置)',
    '(已自定义)',
  ];
  for(const text of newStrings){
    const en = api.translate(text);
    assert.ok(en && (en !== text || !/[\u4e00-\u9fff]/.test(text)), 'missing EN: ' + text);
    assert.ok(html.includes('"' + text + '":'), 'missing dict key: ' + text);
    const hant = api.translateHant(text);
    assert.ok(hant, 'missing Hant: ' + text);
  }

  console.log = realLog;
  console.log('login onboarding warm-up UI assertions passed');
  process.exit(0);
})().catch(err => {
  console.log = realLog;
  console.error(err && err.stack || err);
  process.exit(1);
});
