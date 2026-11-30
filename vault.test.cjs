'use strict';

// 分权封存案卷的单元/边界测试。零依赖，node --test 运行。

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const {
  Vault, VaultError, edKeygen, edSign, edVerify, xKeygen,
  gcmSeal, gcmOpen, sssSplit, sssCombine, stable, shaHex,
} = require('./vault.cjs');

const REC = path.join(__dirname, 'records');
const rows = JSON.parse(fs.readFileSync(path.join(REC, 'segments.json'), 'utf8'));
const seg = Object.fromEntries(rows.map((r) => [r.id, r]));

function freshVault() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-test-'));
  Vault.init(root, path.join(REC, 'custodians.json'));
  return { root, v: (now = 0) => new Vault(root, now) };
}
function sealAll(v) {
  v(0).seal('archive', seg.s1);
  v(1).seal('archive', seg.s2);
  v(2).seal('archive', seg['s2-v2']);
}

test('Ed25519 签名可验、篡改即失败', () => {
  const k = edKeygen();
  const sig = edSign(k.privPem, 'message');
  assert.ok(edVerify(k.pubPem, 'message', sig));
  assert.equal(edVerify(k.pubPem, 'other', sig), false);
});

test('AES-256-GCM 篡改 AAD 或密文均无法打开', () => {
  const key = Buffer.alloc(32, 7);
  const box = gcmSeal(key, 'plain', 'aad');
  assert.equal(gcmOpen(key, box, 'aad').toString(), 'plain');
  assert.throws(() => gcmOpen(key, box, 'wrong-aad'));
  box.ct = box.ct.slice(0, -2) + 'AA';
  assert.throws(() => gcmOpen(key, box, 'aad'));
});

test('Shamir 2/3：任两片可重建，单片不行，错片组合失败', () => {
  const secret = Buffer.from('0123456789abcdef0123456789abcdef', 'hex');
  const shares = sssSplit(secret, 3, 2);
  assert.deepEqual(sssCombine([shares[0], shares[2]]), secret);
  assert.deepEqual(sssCombine([shares[1], shares[2]]), secret);
  assert.throws(() => sssCombine([shares[0]]));
  const tampered = { x: shares[1].x, y: Buffer.from(Buffer.from(shares[1].y, 'base64')).toString('base64') };
  const buf = Buffer.from(tampered.y, 'base64'); buf[0] ^= 0xff; tampered.y = buf.toString('base64');
  assert.notDeepEqual(sssCombine([shares[0], tampered]), secret);
});

test('X25519 定向封装只有受领人私钥可开', () => {
  const recipient = xKeygen();
  const other = xKeygen();
  const { xSeal, xOpen } = require('./vault.cjs');
  const env = xSeal(recipient.pubPem, 'secret-payload', 'aad');
  assert.equal(xOpen(recipient.privPem, env, 'aad').toString(), 'secret-payload');
  assert.throws(() => xOpen(other.privPem, env, 'aad'));
  assert.throws(() => xOpen(recipient.privPem, env, 'other-aad'));
});

test('规范化 JSON 与键序无关', () => {
  assert.equal(stable({ a: 1, b: 2 }), stable({ b: 2, a: 1 }));
  assert.notEqual(stable({ a: [1, 2] }), stable({ a: [2, 1] }));
});

test('封存后普通区只有密文与摘要，分片在三个独立入口且 0600', () => {
  const { root, v } = freshVault();
  sealAll(v);
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) =>
    (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  for (const f of [...walk(path.join(root, 'catalog')), path.join(root, 'registry.json')]) {
    const text = fs.readFileSync(f, 'utf8');
    for (const r of rows) assert.ok(!text.includes(r.synthetic_text));
    assert.ok(!/"y"\s*:/.test(text));
  }
  for (const org of ['archive', 'sponsor', 'safety']) {
    const sf = path.join(root, 'entries', org, 'shares', 'audit-x__s1--v1.json');
    assert.equal(fs.statSync(sf).mode & 0o777, 0o600);
  }
});

test('门槛：archive 必须参与且按组织计票', () => {
  const { v } = freshVault();
  sealAll(v);
  const req = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  v(5).consent('sponsor', req.id);
  v(5).consent('safety', req.id);
  assert.throws(() => v(5).release('sponsor', req.id, 's1:v1'), /archive/);
  v(6).consent('archive', req.id);
  v(6).release('archive', req.id, 's1:v1');
  assert.throws(() => v(6).release('archive', req.id, 's1:v1'), /已释放/);
});

test('跨请求同意不可凑用：指纹绑定请求号与精确范围', () => {
  const { root, v } = freshVault();
  sealAll(v);
  const a = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  const b = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1', 's2:v2'], ttl: 10 });
  v(5).consent('archive', a.id);
  v(5).consent('sponsor', a.id);
  // 把 a 的同意与释放材料拷进 b
  for (const kind of ['consents', 'releases']) {
    const src = path.join(root, 'requests', a.id, kind);
    const dst = path.join(root, 'requests', b.id, kind);
    for (const f of fs.readdirSync(src)) fs.copyFileSync(path.join(src, f), path.join(dst, f));
  }
  const idx = v(5).index('audit-x');
  const bState = idx.requests.find((r) => r.id === b.id);
  assert.ok(bState.fragments.every((f) => f.quorum === false));
});

test('轮换后旧账户同意对受理中申请失效，已收结事实仍可验证', () => {
  const { root, v } = freshVault();
  sealAll(v);
  const done = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  v(5).consent('archive', done.id); v(5).consent('sponsor', done.id);
  v(6).release('archive', done.id, 's1:v1'); v(6).release('sponsor', done.id, 's1:v1');
  v(7).unseal(done.id); v(8).pickup('review-4', done.id); v(9).close(done.id);

  const pending = v(10).request('review-4', { caseId: 'audit-x', scopeTokens: ['s2:v2'], ttl: 8 });
  v(10).consent('archive', pending.id);
  v(11).rotate('archive', 'archive-old', 'archive-new', 'archive-new');
  assert.throws(() => v(11).consent('archive', pending.id), /离任/);
  assert.ok(v(11).verifyOutbox(done.id).ok);
  // 新角色复核后可继续
  v(11).consent('archive-new', pending.id);
  v(11).consent('safety', pending.id);
  v(11).release('archive-new', pending.id, 's2:v2');
  v(11).release('safety', pending.id, 's2:v2');
  assert.deepEqual(v(11).unseal(pending.id).opened.map((r) => r.segment), ['s2']);
});

test('摘要撤回后其他片段可独立处理，替换密文不会自动获得会签', () => {
  const { v } = freshVault();
  sealAll(v);
  const req = v(8).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1', 's2:v2'], ttl: 6 });
  v(8).consent('archive', req.id);
  v(8).consent('safety', req.id, ['s2:v2']);
  v(9).consent('sponsor', req.id, ['s1:v1']);
  v(10).withdraw('audit-x', 's2', 1);
  v(10).release('archive', req.id, 's2:v2');
  v(10).release('safety', req.id, 's2:v2');
  v(10).release('archive', req.id, 's1:v1');
  v(10).release('sponsor', req.id, 's1:v1');
  const r = v(10).unseal(req.id);
  assert.deepEqual(r.opened.map((x) => x.segment).sort(), ['s1', 's2']);
  assert.throws(() => v(10).release('archive', req.id, 's2:v1'), /撤回|无当前可封存/);
});

test('续办：沿用原范围 + 新增片段须新同意', () => {
  const { v } = freshVault();
  sealAll(v);
  const first = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  v(5).consent('archive', first.id); v(5).consent('sponsor', first.id);
  v(6).release('archive', first.id, 's1:v1'); v(6).release('sponsor', first.id, 's1:v1');
  v(7).unseal(first.id); v(8).pickup('review-4', first.id); v(9).close(first.id);

  const ren = v(13).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 6,
    renewalOf: first.id, addTokens: ['s2:v2'] });
  assert.throws(() => v(13).unseal(ren.id), /没有任何片段/);
});

test('续办在轮换后由新 archive 完成沿用释放与新增会签', () => {
  const { v } = freshVault();
  sealAll(v);
  const first = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  v(5).consent('archive', first.id); v(5).consent('sponsor', first.id);
  v(6).release('archive', first.id, 's1:v1'); v(6).release('sponsor', first.id, 's1:v1');
  v(7).unseal(first.id); v(8).pickup('review-4', first.id); v(9).close(first.id);
  v(11).rotate('archive', 'archive-old', 'archive-new', 'archive-new');

  const ren = v(13).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 6,
    renewalOf: first.id, addTokens: ['s2:v2'] });
  v(13).consent('archive-new', ren.id, ['s2:v2']);
  v(13).consent('sponsor', ren.id, ['s2:v2']);
  v(13).release('archive-new', ren.id, 's2:v2');
  v(13).release('sponsor', ren.id, 's2:v2');
  v(13).release('archive-new', ren.id, 's1:v1');
  const r = v(13).unseal(ren.id);
  assert.deepEqual(r.opened.map((x) => `${x.segment}:v${x.version}`).sort(), ['s1:v1', 's2:v2']);
  v(13).pickup('review-4', ren.id);
  const ev = v(13).close(ren.id);
  assert.ok(v(13).verifyOutbox(ren.id).ok);
  assert.equal(ev.range_root, shaHex(stable(ev.range)));
});

test('半开时间区间：到期分钟不可领件/解封', () => {
  const { v } = freshVault();
  sealAll(v);
  const req = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  v(5).consent('archive', req.id); v(5).consent('sponsor', req.id);
  v(6).release('archive', req.id, 's1:v1'); v(6).release('sponsor', req.id, 's1:v1');
  assert.throws(() => v(14).unseal(req.id), /期限/);
  v(7).unseal(req.id);
  assert.throws(() => v(14).pickup('review-4', req.id), /期限/);
});

test('受领人只能打开自己获准的包裹且明文仅在其收件箱', () => {
  const { root, v } = freshVault();
  sealAll(v);
  const req = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  v(5).consent('archive', req.id); v(5).consent('sponsor', req.id);
  v(6).release('archive', req.id, 's1:v1'); v(6).release('sponsor', req.id, 's1:v1');
  v(7).unseal(req.id);
  const r = v(8).pickup('review-4', req.id);
  assert.equal(fs.readFileSync(path.join(r.inbox, 's1--v1.txt'), 'utf8'), seg.s1.synthetic_text);
  // 包裹中不含 DEK
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'requests', req.id, 'package.json'), 'utf8'));
  const shareDir = path.join(root, 'entries', 'archive', 'shares');
  const dekShares = fs.readdirSync(shareDir).map((f) => JSON.parse(fs.readFileSync(path.join(shareDir, f), 'utf8')).y);
  for (const y of dekShares) assert.ok(!JSON.stringify(pkg).includes(y));
});

test('索引区分可办范围、已打开编号与须重新征得同意的原因', () => {
  const { v } = freshVault();
  sealAll(v);
  const req = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 5 });
  v(5).consent('archive', req.id); v(5).consent('sponsor', req.id);
  v(6).release('archive', req.id, 's1:v1'); v(6).release('sponsor', req.id, 's1:v1');
  v(7).unseal(req.id); v(8).pickup('review-4', req.id); v(9).close(req.id);
  v(12).withdraw('audit-x', 's2', 1);
  const idx = v(20).index('audit-x');
  assert.ok(idx.current_actionable.some((r) => r.segment === 's1' && r.status === 'sealed'));
  assert.ok(idx.previously_opened.some((o) => o.request === req.id));
  assert.ok(idx.reconsent_required.some((r) => r.segment === 's2' && r.version === 1 && /撤回/.test(r.reason)));
  assert.ok(idx.reconsent_required.some((r) => /使用期限/.test(r.reason)));
  assert.ok(!JSON.stringify(idx).includes(seg.s1.synthetic_text));
});

test('出库验证能检出篡改的证据', () => {
  const { root, v } = freshVault();
  sealAll(v);
  const req = v(4).request('review-4', { caseId: 'audit-x', scopeTokens: ['s1:v1'], ttl: 10 });
  v(5).consent('archive', req.id); v(5).consent('sponsor', req.id);
  v(6).release('archive', req.id, 's1:v1'); v(6).release('sponsor', req.id, 's1:v1');
  v(7).unseal(req.id); v(8).pickup('review-4', req.id); v(9).close(req.id);
  const evFile = path.join(root, 'outbox', req.id, 'evidence.json');
  const ev = JSON.parse(fs.readFileSync(evFile, 'utf8'));
  ev.consents[0].sig = edSign(edKeygen().privPem, 'forged');
  fs.writeFileSync(evFile, JSON.stringify(ev));
  const verdict = v(9).verifyOutbox(req.id);
  assert.equal(verdict.ok, false);
  assert.ok(verdict.errors.length > 0);
});
