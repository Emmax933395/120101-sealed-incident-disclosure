#!/usr/bin/env node
'use strict';

// 端到端演练：封存 → 范围申请 → 独立会签 → 定向解封 → 领件 → 收结，
// 以及轮换、摘要撤回、续办、到期与各类越权/搭便车攻击的拒绝验证。
// 全程使用本地合成密钥与独立受领入口。

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Vault } = require('./vault.cjs');

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'sealed-drill-'));
const REC = path.join(__dirname, 'records');
const rows = JSON.parse(fs.readFileSync(path.join(REC, 'segments.json'), 'utf8'));
const seg = Object.fromEntries(rows.map((r) => [r.id, r]));
let pass = 0;
const check = (name, fn) => { fn(); pass += 1; console.log(`  ✓ ${name}`); };
const rejects = (name, fn, match) => {
  assert.throws(fn, (e) => e instanceof Error && (!match || new RegExp(match).test(e.message)), `应被拒绝：${name}`);
  pass += 1; console.log(`  ✓ 拒绝：${name}`);
};

console.log(`演练案卷目录：${ROOT}`);
console.log('— 1. 初始化与封存 —');
Vault.init(ROOT, path.join(REC, 'custodians.json'));
const v = (now) => new Vault(ROOT, now);

check('archive 封存 s1、s2-v1、s2-v2（片段独立加密，DEK 2/3 分片）', () => {
  v(0).seal('archive', seg.s1);
  v(1).seal('archive', seg.s2);
  v(2).seal('archive', seg['s2-v2']); // 旧版 s2 v1 自动标记 superseded
});

rejects('非 archive 入口不能封存', () => v(2).seal('sponsor', seg.s1), 'archive');
rejects('同一版次不能重复封存', () => v(2).seal('archive', seg.s1), '已封存');

check('普通档案区不含正文、DEK 或可用分片', () => {
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) =>
    (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  const publicFiles = [...walk(path.join(ROOT, 'catalog')), path.join(ROOT, 'registry.json')];
  for (const f of publicFiles) {
    const text = fs.readFileSync(f, 'utf8');
    for (const r of rows) assert.ok(!text.includes(r.synthetic_text), `${f} 泄漏片段正文`);
    assert.ok(!text.includes('"y"'), `${f} 出现分片材料`);
  }
  // 分片只存在于各组织独立入口
  for (const org of ['archive', 'sponsor', 'safety']) {
    const sf = path.join(ROOT, 'entries', org, 'shares', 'audit-x__s1--v1.json');
    assert.equal((fs.statSync(sf).mode & 0o777), 0o600);
  }
});

console.log('— 2. narrow 申请（仅 s1）—');
let narrow;
check('受领人 review-4 在第 4 分钟提交 narrow，期限 10 分钟', () => {
  narrow = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  assert.deepEqual(narrow.window, { start: 4, end: 14 });
});
rejects('期限超过 20 分钟上限', () => v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 21 }), '20');

check('archive 先作出同意', () => {
  v(5).consent('archive', narrow.id);
});
rejects('单一组织（含 archive）同意不足门槛，不能释放分片', () =>
  (new Vault(ROOT, 5)).release('archive', narrow.id, 's1:v1'), '门槛');
check('sponsor 在其独立入口补足第二组织同意', () => {
  v(5).consent('sponsor', narrow.id);
});

check('两组织各自释放分片，材料只进 requests/ 工作区', () => {
  v(6).release('archive', narrow.id, 's1:v1');
  v(6).release('sponsor', narrow.id, 's1:v1');
  assert.ok(fs.existsSync(path.join(ROOT, 'requests', narrow.id, 'releases', 'archive--s1--v1.json')));
  assert.ok(!fs.existsSync(path.join(ROOT, 'catalog', 'audit-x', 'releases')));
});

rejects('受领人入口不能释放保管方分片', () => v(6).release('review-4', narrow.id, 's1:v1'), '保管方');

let narrowPkg;
check('解封台重建 DEK，一次性密钥封装定向包裹（受领人无 DEK）', () => {
  const r = v(7).unseal(narrow.id);
  assert.deepEqual(r.opened.map((x) => x.segment), ['s1']);
  narrowPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'requests', narrow.id, 'package.json'), 'utf8'));
  assert.ok(!JSON.stringify(narrowPkg).includes(seg.s1.synthetic_text));
});
rejects('其他入口无法领件', () => v(7).pickup('sponsor', narrow.id), '保管方|受领人');
check('受领人在期限内领件并解密，明文仅落其独立收件箱', () => {
  const r = v(8).pickup('review-4', narrow.id);
  assert.deepEqual(r.opened.map((x) => x.segment), ['s1']);
  const txt = fs.readFileSync(path.join(r.inbox, 's1--v1.txt'), 'utf8');
  assert.equal(txt, seg.s1.synthetic_text);
});
rejects('到期分钟（14）领件被拒绝', () => v(14).pickup('review-4', narrow.id), '期限');
check('收结：粉碎分片、出库存档含可验证范围证明与访问证据', () => {
  const ev = v(9).close(narrow.id);
  assert.equal(ev.status, 'closed');
  assert.equal(fs.readdirSync(path.join(ROOT, 'requests', narrow.id, 'releases')).length, 0);
  const verdict = v(9).verifyOutbox(narrow.id);
  assert.ok(verdict.ok, JSON.stringify(verdict.errors));
});

console.log('— 3. wide 申请（s1+s2 当前版次）与跨请求隔离 —');
let wide;
check('第 8 分钟提交 wide，绑定精确版次（s2 取当前 v2）', () => {
  wide = v(8).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1', 's2'], ttl: 6 });
  assert.deepEqual(wide.scope.map((x) => `${x.segment}:v${x.version}`), ['s1:v1', 's2:v2']);
});
check('同意可以逐片段作出：archive 全量、safety 仅 s2', () => {
  v(8).consent('archive', wide.id);
  v(8).consent('safety', wide.id, ['s2:v2']);
});
check('索引逐片段显示门槛状态：s2 达门槛，s1 仍缺第二组织', () => {
  const idx = v(8).index('audit-x');
  const req = idx.requests.find((r) => r.id === wide.id);
  const s1 = req.fragments.find((f) => f.fragment === 's1:1');
  const s2 = req.fragments.find((f) => f.fragment === 's2:2');
  assert.equal(s2.quorum, true);
  assert.equal(s1.quorum, false);
});

check('把 narrow 的同意文件拷进 wide 工作区也无法搭便车（指纹含请求号）', () => {
  const src = path.join(ROOT, 'requests', narrow.id, 'consents', 'sponsor--role-b.json');
  const dst = path.join(ROOT, 'requests', wide.id, 'consents', 'sponsor--role-b.json');
  fs.copyFileSync(src, dst);
  const idx = v(8).index('audit-x');
  const req = idx.requests.find((r) => r.id === wide.id);
  const s2 = req.fragments.find((f) => f.fragment === 's2:2');
  assert.deepEqual(s2.active_orgs.sort(), ['archive', 'safety']); // 外请求同意不计入
  fs.rmSync(dst);
});
rejects('范围外片段不能搭便车释放', () => {
  const rogue = v(8).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 5 });
  v(8).consent('archive', rogue.id);
  v(8).consent('sponsor', rogue.id);
  v(8).release('archive', rogue.id, 's2:v2');
}, '不在本申请范围');

console.log('— 4. 第 11 分钟人事轮换：archive-old 离任 —');
let rotation;
check('新入口 archive-new 取得新 Ed25519 密钥并继承分片持有，旧账户登记失效', () => {
  rotation = v(11).rotate('archive', 'archive-old', 'archive-new', 'archive-new');
  const reg = v(11).registry();
  assert.equal(reg.orgs.archive.current, rotation.now);
  assert.equal(reg.orgs.archive.accounts[0].status, 'revoked');
});
rejects('旧账户对受理中申请的继续操作被拒，须按新有效角色复核', () =>
  v(11).consent('archive', wide.id), '离任');
check('已收结的 narrow 作为历史事实留存且仍可验证', () => {
  assert.ok(v(11).verifyOutbox(narrow.id).ok);
});

console.log('— 5. 第 12 分钟撤回 s2 v1 摘要 —');
check('撤回只影响 s2 v1；s2 v2 与 s1 可独立继续', () => {
  v(12).withdraw('audit-x', 's2', 1);
  const idx = v(12).index('audit-x');
  const item = idx.reconsent_required.find((r) => r.segment === 's2' && r.version === 1);
  assert.ok(item.reason.includes('撤回'));
});
check('wide 仍可就满足门槛的片段继续会签（新 archive + safety 对 s2 v2）', () => {
  v(12).consent('archive-new', wide.id);
  v(12).release('archive-new', wide.id, 's2:v2');
  v(12).release('safety', wide.id, 's2:v2');
  const r = v(12).unseal(wide.id);
  assert.deepEqual(r.opened.map((x) => `${x.segment}:v${x.version}`), ['s2:v2']);
  assert.ok(r.blocked.length >= 0);
});
rejects('整案会签不会自动对替换密文有效：对已撤回 v1 的释放被拒', () =>
  v(12).release('archive-new', wide.id, 's2:v1'), '撤回|无当前可封存');

console.log('— 6. 续办：原范围沿用，新增片段另获同意 —');
let renewal;
check('基于已收结 narrow 续办：沿用 s1 v1，新增 s2 v2', () => {
  renewal = v(13).request('review-4', {
    caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 6,
    renewalOf: narrow.id, addTokens: ['s2:v2'],
  });
  assert.equal(renewal.kind, 'renewal');
  assert.deepEqual(renewal.carry.map((x) => x.segment), ['s1']);
  assert.deepEqual(renewal.added.map((x) => x.segment), ['s2']);
});
rejects('新增片段未获新同意前不能解封', () => v(13).unseal(renewal.id), '同意不足|会签|没有任何片段');
check('新增 s2 v2 取得两组织新同意；沿用 s1 仅需 archive 当期角色释放', () => {
  v(13).consent('archive-new', renewal.id, ['s2:v2']);
  v(13).consent('sponsor', renewal.id, ['s2:v2']);
  v(13).release('archive-new', renewal.id, 's2:v2');
  v(13).release('sponsor', renewal.id, 's2:v2');
  v(13).release('archive-new', renewal.id, 's1:v1');
  const r = v(13).unseal(renewal.id);
  assert.deepEqual(r.opened.map((x) => `${x.segment}:v${x.version}`).sort(), ['s1:v1', 's2:v2']);
});
rejects('续办沿用片段与原摘要不一致时被拒（原范围 s1 v1，却声明沿用已撤回的 s2 v1）', () =>
  v(13).request('review-4', { caseId: 'audit-x', scopeTokens: ['s2:v1'], ttl: 5, renewalOf: narrow.id, addTokens: ['s2:v2'] }),
  '不一致|无当前可封存');
check('续办领件、收结与出库验证', () => {
  v(13).pickup('review-4', renewal.id);
  v(13).close(renewal.id);
  assert.ok(v(13).verifyOutbox(renewal.id).ok);
});

console.log('— 7. 同组织新旧账户不能凑足同意 —');
check('同一组织两个账户的同意只计一票', () => {
  const probe = v(15).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 4 });
  // 旧 archive 账户已失效；即便手工放入其同意文件也只产生无效票
  const reg = v(15).registry();
  const oldAcc = reg.orgs.archive.accounts[0];
  const { Vault: V } = require('./vault.cjs');
  // 用旧入口密钥签一份同意（模拟旧账户残留操作）
  const oldEntry = JSON.parse(fs.readFileSync(path.join(ROOT, 'entries', 'archive', 'keys.json'), 'utf8'));
  const { edSign, stable, shaHex } = require('./vault.cjs');
  const reqBody = JSON.parse(fs.readFileSync(path.join(ROOT, 'requests', probe.id, 'request.json'), 'utf8'));
  const fp = stable({ request_id: probe.id, case: reqBody.case, recipient: reqBody.recipient,
    recipient_pub_hash: reqBody.recipient_pub_hash, scope: reqBody.scope, window: reqBody.window,
    kind: reqBody.kind, renewal_of: reqBody.renewal_of });
  const record = { request_id: probe.id, org: 'archive', account: oldAcc.id, holder: oldAcc.holder,
    covered: reqBody.scope, fingerprint: shaHex(fp), sig: edSign(oldEntry.privPem, fp + '|' + stable(reqBody.scope)), at: 15 };
  fs.writeFileSync(path.join(ROOT, 'requests', probe.id, 'consents', 'archive--role-a.json'), JSON.stringify(record));
  v(15).consent('sponsor', probe.id);
  const idx = v(15).index('audit-x');
  const frag = idx.requests.find((r) => r.id === probe.id).fragments[0];
  assert.equal(frag.quorum, false);
  rejects('释放仍被门槛拒绝', () => v(15).release('sponsor', probe.id, 's1:v1'), '门槛');
});

console.log('— 8. 到期与普通索引 —');
check('到期请求进入 reconsent_required 并注明原因；历史已打开编号可查', () => {
  const idx = v(20).index('audit-x');
  assert.ok(idx.reconsent_required.some((r) => r.reason && r.reason.includes('使用期限')));
  const openedIds = idx.previously_opened.map((o) => o.request);
  assert.ok(openedIds.includes(narrow.id));
  assert.ok(openedIds.includes(renewal.id));
  const serialized = JSON.stringify(idx);
  assert.ok(!serialized.includes(seg.s1.synthetic_text));
});

console.log(`\n全部 ${pass} 项演练断言通过。`);
console.log(`案卷保留在 ${ROOT}（可删除）；交互模式：node seal.cjs shell --vault ${ROOT}`);
