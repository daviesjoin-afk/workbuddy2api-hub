/* UI contract tests for proxy slot max_accounts cap, quick-add, password masking,
 * full-slot disabling, and capacity-aware autoAssignSlots.
 * Run with Node: node tests/_test_proxy_slot_cap_ui.js
 */
'use strict';

const assert = require('assert');
const {dashboardHtml, dashboardScript} = require('./_dashboard_source.js');
const dom = require('./_dom_stub.js');

const html = dashboardHtml();
const script = dashboardScript();

const SECRET_PASS = 'supersecret9988';
const SLOT_URL_CRED = 'http://wbhome:' + SECRET_PASS + '@172.19.0.1:18080';

let mockSlots = [
  {id: 's1', name: '家宽1', label: '家宽1', url: SLOT_URL_CRED, enabled: true, max_accounts: 1, bound: 1, full: true, ip: '122.224.170.76'},
  {id: 's2', name: '家宽2', label: '家宽2', url: 'http://172.19.0.1:18081', enabled: true, max_accounts: 1, bound: 0, full: false, ip: ''},
];
let mockAccounts = [
  {uid: 'u1', nickname: 'A1', enabled: true, proxySlot: 's1', realm: 'cn'},
  {uid: 'u2', nickname: 'A2', enabled: true, proxySlot: '', realm: 'cn'},
  {uid: 'u3', nickname: 'A3', enabled: true, proxySlot: '', realm: 'cn'},
  {uid: 'u4', nickname: 'A4', enabled: true, proxySlot: '', realm: 'cn'},
];
const assignedCalls = [];
const fetchLog = [];
const postedLog = [];
let rejectSlotSetOnce = null;
const toasts = [];

dom.installDom({
  fetch: (url, init) => {
    const target = String(url);
    fetchLog.push(target);
    const body = init && init.body ? JSON.parse(init.body) : null;
    if(init && init.method === 'POST') postedLog.push({url: target, body});
    let payload = {ok: true};
    let status = 200;
    if(target === '/proxy/slots'){
      payload = {slots: mockSlots};
    } else if(target.indexOf('/accounts?realm=') === 0){
      payload = {accounts: mockAccounts};
    } else if(target === '/accounts/login/start'){
      payload = {state: 'st-re-1', authUrl: 'https://example/re', realm: body.realm, platform: 'CLI', proxySlot: body.proxySlot || '', proxy: '172.19.0.1:18080', reloginUid: body.reloginUid || ''};
    } else if(target === '/accounts/set'){
      assignedCalls.push(body);
      if(rejectSlotSetOnce && body.proxySlot === rejectSlotSetOnce){
        rejectSlotSetOnce = null;
        status = 409;
        payload = {error: {message: 'proxy slot s2 is full (1/1)', type: 'proxy_slot_full'}};
      } else {
        const acct = mockAccounts.find(a => a.uid === body.uid);
        if(acct) acct.proxySlot = body.proxySlot;
        const slot = mockSlots.find(s => s.id === body.proxySlot);
        if(slot) slot.bound = (slot.bound || 0) + 1;
        payload = {account: acct};
      }
    }
    return Promise.resolve({
      status: status,
      ok: status >= 200 && status < 300,
      json: () => Promise.resolve(payload),
      text: () => Promise.resolve(JSON.stringify(payload)),
    });
  },
});

const realLog = console.log;
console.log = () => {};
const api = new Function(script + `
  toast = function(msg, kind){ global.__toasts.push([msg, kind]); };
  loadAccounts = async function(){};
  acctScopeUids = function(){ return {uids: (window.ACCOUNTS || []).map(a => a.uid)}; };
  return {
    setSlots: s => { PROXY_SLOTS = s; },
    getSlots: () => PROXY_SLOTS,
    setAccounts: a => { window.ACCOUNTS = a; },
    renderProxySlots,
    addProxySlotRow,
    slotPayload,
    toggleProxyCredsMask,
    maskProxyUrl,
    slotSelectHtml,
    loadLoginProxyOptions,
    openLoginModal,
    closeLogin,
    autoAssignSlots,
    stopLoginTimer: () => { if(loginTimer){ clearInterval(loginTimer); loginTimer = null; } },
    translate: s => window.WB_I18N.translate(s),
    translateHant: s => window.WB_I18N.translateHant(s),
  };
`)();
global.__toasts = toasts;

(async () => {
  // 1. Default render masks proxy password, shows max_accounts, full badge, and bottom + 新增槽位 button.
  api.setSlots(JSON.parse(JSON.stringify(mockSlots)));
  api.renderProxySlots();
  const slotHtml = dom.byId('slotList').innerHTML;
  assert.ok(!slotHtml.includes(SECRET_PASS), 'proxy password must be masked by default');
  assert.ok(slotHtml.includes('http://wbhome:****@172.19.0.1:18080'), 'masked url expected');
  assert.ok(slotHtml.includes('1 / 1'), 'bound/max ratio expected');
  assert.ok(slotHtml.includes('已满'), 'full badge expected');
  assert.ok(slotHtml.includes('+ 新增槽位'), 'bottom quick-add button expected');
  assert.ok(slotHtml.includes('显示代理密码'), 'show-password toggle expected');

  // slotPayload still sends exact real unmasked URL and max_accounts!
  const pl = api.slotPayload();
  assert.strictEqual(pl[0].url, SLOT_URL_CRED);
  assert.strictEqual(pl[0].max_accounts, 1);

  // Toggling mask reveals plaintext and switches button label.
  api.toggleProxyCredsMask();
  const revealedHtml = dom.byId('slotList').innerHTML;
  assert.ok(revealedHtml.includes(SECRET_PASS), 'plaintext expected when mask off');
  assert.ok(revealedHtml.includes('隐藏代理密码'), 'hide-password toggle expected');
  api.toggleProxyCredsMask();

  // Adding a new row while mask is ON still leaves the new blank row editable (no readonly).
  api.addProxySlotRow();
  assert.strictEqual(api.getSlots().length, 3);
  assert.strictEqual(api.getSlots()[2].max_accounts, 0);
  const afterAdd = dom.byId('slotList').innerHTML;
  assert.ok(afterAdd.includes('PROXY_SLOTS[2].url=this.value'), 'new blank row must remain editable');

  // Restore clean 2 slots for dropdown & auto-assign checks.
  api.setSlots(JSON.parse(JSON.stringify(mockSlots)));

  // 2. Account table slotSelectHtml disables full slot for other accounts, keeps enabled for owner.
  const htmlForOther = api.slotSelectHtml({uid: 'u2', proxySlot: ''});
  assert.ok(/value="s1"[^>]*disabled/.test(htmlForOther), 's1 should be disabled for u2: ' + htmlForOther);
  assert.ok(htmlForOther.includes('已满 1/1'), htmlForOther);
  assert.ok(!/value="s2"[^>]*disabled/.test(htmlForOther), 's2 should remain enabled for u2');

  const htmlForOwner = api.slotSelectHtml({uid: 'u1', proxySlot: 's1'});
  assert.ok(/value="s1"[^>]*selected/.test(htmlForOwner), 's1 selected for owner u1');
  assert.ok(!/value="s1"[^>]*disabled/.test(htmlForOwner), 's1 must NOT be disabled for current owner u1');

  // 3. Login modal loadLoginProxyOptions disables full slot and resets kept value if full.
  const loginSel = document.getElementById('loginProxySlot');
  loginSel.value = 's1';
  await api.loadLoginProxyOptions();
  const loginOpts = loginSel.innerHTML;
  assert.ok(/value="s1"[^>]*disabled/.test(loginOpts), 'full s1 must be disabled in login modal');
  assert.strictEqual(loginSel.value, '', 'full kept slot must fall back to direct');

  // 3b. Exclusive-slot owner re-login enables & pre-selects s1 and posts reloginUid.
  window.VIEW_REALM = 'cn';
  api.setAccounts(mockAccounts);
  postedLog.length = 0;
  await api.openLoginModal('cn', 'u1');
  await new Promise(resolve => process.nextTick(resolve));
  const reloginOpts = loginSel.innerHTML;
  assert.ok(!/value="s1"[^>]*disabled/.test(reloginOpts), 'owner relogin must NOT disable s1: ' + reloginOpts);
  assert.ok(reloginOpts.includes('（当前账号重登）'), 'owner relogin label expected');
  assert.strictEqual(loginSel.value, 's1', 'owner relogin must pre-select s1');
  const startCall = postedLog.find(p => p.url === '/accounts/login/start');
  assert.ok(startCall && startCall.body.reloginUid === 'u1', JSON.stringify(startCall));
  assert.strictEqual(startCall.body.proxySlot, 's1');
  api.stopLoginTimer();
  api.closeLogin();

  // 4. autoAssignSlots refreshes /proxy/slots, respects max_accounts=1, and pivots on 409.
  mockSlots = [
    {id: 's1', name: '家宽1', label: '家宽1', url: SLOT_URL_CRED, enabled: true, max_accounts: 1, bound: 1, full: true},
    {id: 's2', name: '家宽2', label: '家宽2', url: 'http://172.19.0.1:18081', enabled: true, max_accounts: 1, bound: 0, full: false},
    {id: 's3', name: '家宽3', label: '家宽3', url: 'http://172.19.0.1:18082', enabled: true, max_accounts: 1, bound: 0, full: false},
  ];
  // Set stale local PROXY_SLOTS to prove autoAssignSlots refreshes /proxy/slots first.
  api.setSlots([{id: 'stale', name: '旧', url: 'http://127.0.0.1:1', enabled: true, max_accounts: 0, bound: 0}]);
  fetchLog.length = 0;
  assignedCalls.length = 0;
  toasts.length = 0;
  rejectSlotSetOnce = 's2';
  await api.autoAssignSlots(null);
  assert.ok(fetchLog.includes('/proxy/slots'), 'autoAssignSlots must refresh /proxy/slots');
  assert.strictEqual(assignedCalls.length, 2, 'should try s2 (409) then pivot to s3');
  assert.strictEqual(assignedCalls[0].proxySlot, 's2');
  assert.strictEqual(assignedCalls[1].uid, 'u2');
  assert.strictEqual(assignedCalls[1].proxySlot, 's3');
  assert.ok(toasts.some(([m, k]) => k === 'warn' && m.includes('另有 2 个账号')), JSON.stringify(toasts));

  // Second run when ALL slots are full -> 0 calls + warning toast.
  mockSlots = [
    {id: 's1', name: '家宽1', url: SLOT_URL_CRED, enabled: true, max_accounts: 1, bound: 1},
    {id: 's2', name: '家宽2', url: 'http://172.19.0.1:18081', enabled: true, max_accounts: 1, bound: 1},
    {id: 's3', name: '家宽3', url: 'http://172.19.0.1:18082', enabled: true, max_accounts: 1, bound: 1},
  ];
  assignedCalls.length = 0;
  toasts.length = 0;
  await api.autoAssignSlots(null);
  assert.strictEqual(assignedCalls.length, 0);
  assert.ok(toasts.some(([m, k]) => k === 'warn' && m.includes('达到绑定上限')), JSON.stringify(toasts));

  // 5. Sticky-session template badge & masked URL keeps {uid} visible while hiding password.
  const tplUrl = 'http://resi-session-{uid}:' + SECRET_PASS + '@gate.resi.example:9000';
  const maskedTpl = api.maskProxyUrl(tplUrl);
  assert.strictEqual(maskedTpl, 'http://resi-session-{uid}:****@gate.resi.example:9000');
  api.setSlots([
    {id: 'tpl-1', name: '住宅池', label: '住宅池', url: tplUrl, enabled: true, max_accounts: 0, bound: 5, is_template: true, ip: '122.224.170.76'},
  ]);
  api.renderProxySlots();
  const tplHtml = dom.byId('slotList').innerHTML;
  assert.ok(tplHtml.includes('粘滞模板'), 'sticky template badge expected');
  assert.ok(tplHtml.includes('resi-session-{uid}:****@'), 'masked template should keep {uid} visible');
  assert.ok(!tplHtml.includes(SECRET_PASS), 'template password must stay hidden');

  // 6. Duplicate ID check & i18n dictionary coverage.
  const markup = html.replace(/<script[\s\S]*?<\/script>/g, '');
  const ids = [...markup.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
  const dup = [...new Set(ids.filter((id, i) => ids.indexOf(id) !== i))];
  assert.deepStrictEqual(dup, [], 'duplicate ids: ' + dup.join(', '));

  const newStrings = [
    '绑定上限',
    '+ 新增槽位',
    '隐藏代理密码',
    '显示代理密码',
    '已隐藏代理密码，点击下方「显示代理密码」后可编辑',
    '已满',
    '粘滞模板',
    '已识别 {uid}/{session} 占位符：每个账号自动派生独立粘滞会话 IP',
    '「绑定上限」填 0 或留空表示不限；填 1 即单槽独占（配合静态/独享出口可实现一号一 IP）。',
    '代理池粘滞模板：在用户名中写入 {uid}（如 http://user-session-{uid}:pass@host:port），每个账号自动派生独立粘滞会话。',
    '没有可用的空闲代理槽（所有启用的代理槽均已达到绑定上限）',
    '（当前账号重登）',
  ];
  for(const text of newStrings){
    const en = api.translate(text);
    assert.ok(en && en !== text, 'missing EN translation: ' + text);
    assert.ok(html.includes('"' + text + '":'), 'missing dict key: ' + text);
    const hant = api.translateHant(text);
    assert.ok(hant, 'missing Hant translation: ' + text);
  }

  console.log = realLog;
  console.log('proxy slot cap UI assertions passed');
  process.exit(0);
})().catch(err => {
  console.log = realLog;
  console.error(err && err.stack || err);
  process.exit(1);
});
