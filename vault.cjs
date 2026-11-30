'use strict';

// 分权封存案卷库：片段独立加密、Shamir 分片分持、范围绑定会签、受领人定向解封。
// 仅依赖 Node 内置模块。签名 Ed25519，内容加密 AES-256-GCM，定向封装 X25519+HKDF。

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

class VaultError extends Error {}

// ---------- 编码与规范化 ----------

const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');

function stable(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stable(value[k])}`).join(',')}}`;
}

function sha256(value) {
  return crypto.createHash('sha256').update(Buffer.from(value)).digest();
}
const shaHex = (value) => sha256(value).toString('hex');
const shortId = (value) => shaHex(stable(value)).slice(0, 12);

// ---------- 密码原语 ----------

function edKeygen() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    pubPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}
function edSign(privPem, message) {
  return b64(crypto.sign(null, Buffer.from(message), { key: privPem, format: 'pem' }));
}
function edVerify(pubPem, message, sigB64) {
  try {
    return crypto.verify(null, Buffer.from(message), { key: pubPem, format: 'pem' }, unb64(sigB64));
  } catch {
    return false;
  }
}

function xKeygen() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return {
    pubPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}
function xSeal(recipientPubPem, plaintext, aad) {
  const eph = crypto.generateKeyPairSync('x25519');
  const shared = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(eph.privateKey.export({ type: 'pkcs8', format: 'pem' })),
    publicKey: crypto.createPublicKey(recipientPubPem),
  });
  const wrapKey = crypto.hkdfSync('sha256', shared, sha256(aad), `unseal-package:${aad}`, 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(wrapKey), iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  return {
    eph_pub: eph.publicKey.export({ type: 'spki', format: 'pem' },
    ).replace(/-----[^-]+-----|\n/g, ''),
    iv: b64(iv),
    tag: b64(cipher.getAuthTag()),
    ct: b64(ct),
  };
}
function xOpen(recipientPrivPem, envelope, aad) {
  const ephPub = crypto.createPublicKey({
    key: `-----BEGIN PUBLIC KEY-----\n${envelope.eph_pub.match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----\n`,
    format: 'pem',
  });
  const shared = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(recipientPrivPem),
    publicKey: ephPub,
  });
  const wrapKey = crypto.hkdfSync('sha256', shared, sha256(aad), `unseal-package:${aad}`, 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(wrapKey), unb64(envelope.iv), {
    authTagLength: 16,
  });
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(unb64(envelope.tag));
  return Buffer.concat([decipher.update(unb64(envelope.ct)), decipher.final()]);
}

function gcmSeal(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  return { iv: b64(iv), tag: b64(cipher.getAuthTag()), ct: b64(ct) };
}
function gcmOpen(key, box, aad) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, unb64(box.iv), { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(unb64(box.tag));
  return Buffer.concat([decipher.update(unb64(box.ct)), decipher.final()]);
}

// ---------- GF(256) Shamir 秘密分享（2/3） ----------

const GF_EXP = new Array(512);
const GF_LOG = new Array(256);
(function initGf() {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    let hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x1d; // x^8 = x^4+x^3+x^2+1
  }
  for (let i = 255; i < 512; i += 1) GF_EXP[i] = GF_EXP[i - 255];
})();
const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);
const gfDiv = (a, b) => (a === 0 ? 0 : GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255]);

function sssSplit(secret, sharesN, threshold) {
  const shares = Array.from({ length: sharesN }, () => Buffer.alloc(secret.length));
  for (let i = 0; i < secret.length; i += 1) {
    const coef = [secret[i], ...Array.from({ length: threshold - 1 }, () => crypto.randomBytes(1)[0])];
    for (let x = 1; x <= sharesN; x += 1) {
      let y = 0;
      for (let k = 0; k < threshold; k += 1) y ^= gfMul(coef[k], k === 0 ? 1 : GF_EXP[(GF_LOG[x] * k) % 255]);
      shares[x - 1][i] = y;
    }
  }
  return shares.map((s, idx) => ({ x: idx + 1, y: b64(s) }));
}
function sssCombine(parts) {
  const distinct = new Map();
  for (const p of parts) distinct.set(p.x, unb64(p.y));
  if (distinct.size < 2) throw new VaultError('分片不足，无法重建片段密钥');
  const pts = [...distinct.entries()];
  const len = pts[0][1].length;
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    let b = 0;
    for (const [xj, yj] of pts) {
      let num = 1;
      let den = 1;
      for (const [xm] of pts) {
        if (xm === xj) continue;
        num = gfMul(num, xm);
        den = gfMul(den, xm ^ xj);
      }
      b ^= gfMul(yj[i], gfDiv(num, den));
    }
    out[i] = b;
  }
  return out;
}

// ---------- 案卷库 ----------

const POLICY = {
  threshold: 2,
  required: ['archive'],
  room_max_minutes: 20,
  signature: 'Ed25519',
  encryption: 'AES-256-GCM',
};

class Vault {
  constructor(root, nowMinute = 0) {
    this.root = path.resolve(root);
    this.now = nowMinute;
  }

  get p() {
    const r = this.root;
    return {
      registry: path.join(r, 'registry.json'),
      catalog: path.join(r, 'catalog'),
      requests: path.join(r, 'requests'),
      outbox: path.join(r, 'outbox'),
      entries: path.join(r, 'entries'),
    };
  }

  _read(file, fallback) {
    if (!fs.existsSync(file)) {
      if (fallback !== undefined) return fallback;
      throw new VaultError(`缺少文件：${path.relative(this.root, file)}`);
    }
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  }
  _write(file, obj, secret = false) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
    fs.renameSync(tmp, file);
    if (secret) fs.chmodSync(file, 0o600);
  }
  _secret(file, contents) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, contents, { mode: 0o600 });
    fs.chmodSync(file, 0o600);
  }
  registry() { return this._read(this.p.registry); }
  _saveRegistry(reg) { this._write(this.p.registry, reg); }

  entry(name) {
    const dir = path.join(this.p.entries, name);
    const account = this._read(path.join(dir, 'account.json'));
    const keys = this._read(path.join(dir, 'keys.json'));
    return { dir, account, keys };
  }
  listEntries() {
    if (!fs.existsSync(this.p.entries)) return [];
    return fs.readdirSync(this.p.entries).filter((n) => fs.existsSync(path.join(this.p.entries, n, 'account.json')));
  }
  _findEntry(accountId) {
    for (const name of this.listEntries()) {
      const acc = this._read(path.join(this.p.entries, name, 'account.json'));
      if (acc.account_id === accountId) return name;
    }
    throw new VaultError(`找不到账户 ${accountId} 的独立入口`);
  }

  // ----- 初始化：独立持有目录与登记册 -----

  static init(root, custodiansPath) {
    const custodians = JSON.parse(fs.readFileSync(custodiansPath, 'utf8'));
    const policyRec = custodians.find((r) => r.id === 'policy') || {};
    const policy = { ...POLICY, ...Object.fromEntries(Object.entries(policyRec).filter(([k]) => k !== 'id')) };
    const vault = new Vault(root, 0);
    if (fs.existsSync(root) && fs.readdirSync(root).length > 0) throw new VaultError('案卷目录非空，拒绝覆盖');
    for (const d of [vault.p.catalog, vault.p.requests, vault.p.outbox, vault.p.entries]) fs.mkdirSync(d, { recursive: true });

    const reg = { policy, orgs: {}, recipients: {}, history: [] };
    for (const rec of custodians.filter((r) => r.org)) {
      const keys = edKeygen();
      const accountId = rec.id;
      const entryName = rec.org;
      const account = { kind: 'custodian', org: rec.org, account_id: accountId, holder: rec.holder, successor_holder: rec.successor || null };
      vault._write(path.join(vault.p.entries, entryName, 'account.json'), account);
      vault._secret(path.join(vault.p.entries, entryName, 'keys.json'), JSON.stringify(keys, null, 2));
      fs.mkdirSync(path.join(vault.p.entries, entryName, 'shares'), { recursive: true });
      reg.orgs[rec.org] = {
        current: accountId,
        accounts: [{
          id: accountId, holder: rec.holder, status: 'active',
          since: 0, revoked_at: null, successor: null, ed25519_pub: keys.pubPem,
        }],
      };
    }
    const rkeys = { sign: edKeygen(), seal: xKeygen() };
    vault._write(path.join(vault.p.entries, 'review-4', 'account.json'), {
      kind: 'recipient', recipient_id: 'review-4', holder: 'review-4',
    });
    vault._secret(path.join(vault.p.entries, 'review-4', 'keys.json'), JSON.stringify(rkeys, null, 2));
    fs.mkdirSync(path.join(vault.p.entries, 'review-4', 'inbox'), { recursive: true });
    reg.recipients['review-4'] = {
      ed25519_pub: rkeys.sign.pubPem,
      x25519_pub: rkeys.seal.pubPem,
    };
    vault._saveRegistry(reg);
    return vault;
  }

  // ----- 登记册查询 -----

  _account(reg, org, accountId) {
    const slot = reg.orgs[org];
    if (!slot) throw new VaultError(`未知保管方组织：${org}`);
    const acc = slot.accounts.find((a) => a.id === accountId);
    if (!acc) throw new VaultError(`登记册无账户：${accountId}`);
    return acc;
  }
  _activeAccount(reg, org, accountId) {
    const acc = this._account(reg, org, accountId);
    if (acc.id !== accountId) throw new VaultError(`组织 ${org} 当前有效账户为 ${acc.id}`);
    if (acc.status !== 'active') throw new VaultError(`账户 ${accountId} 已离任（${acc.revoked_at} 分钟），其同意对受理中申请不再有效`);
    return acc;
  }

  // ----- 封存：片段独立加密，DEK 分片分持 -----

  seal(entryName, segmentRec) {
    const reg = this.registry();
    const entry = this.entry(entryName);
    if (entry.account.kind !== 'custodian' || entry.account.org !== 'archive') {
      throw new VaultError('封存必须由 archive 档案员入口执行');
    }
    this._activeAccount(reg, 'archive', entry.account.account_id);
    const caseId = segmentRec.case;
    const segment = segmentRec.segment || segmentRec.id;
    const version = segmentRec.version;
    const revFile = this._revFile(caseId, segment, version);
    if (fs.existsSync(revFile)) throw new VaultError(`片段 ${segment} v${version} 已封存，禁止覆盖`);

    const plaintext = Buffer.from(segmentRec.synthetic_text, 'utf8');
    const dek = crypto.randomBytes(32);
    const box = gcmSeal(dek, plaintext, stable({ segment, version, case: caseId }));
    const plainHash = shaHex(plaintext);
    const digest = shaHex(stable({ segment, version, case: caseId, plaintext_hash: plainHash, box }));

    // 同片段旧版标记为被后续版取代
    const caseDir = path.join(this.p.catalog, caseId);
    if (fs.existsSync(caseDir)) {
      for (const f of fs.readdirSync(caseDir)) {
        const old = this._read(path.join(caseDir, f));
        if (old.segment === segment && old.status === 'sealed') {
          old.status = 'superseded';
          old.replaced_by = { segment, version };
          this._write(path.join(caseDir, f), old);
        }
      }
    }
    const revision = {
      case: caseId, segment, version,
      revision_id: segmentRec.id,
      status: 'sealed', sealed_at: this.now,
      plaintext_hash: plainHash, digest,
      cipher: box, replaced_by: null, withdrawn_at: null,
    };
    this._write(revFile, revision); // 普通档案区：只有密文与摘要，无 DEK/分片

    // DEK 2/3 分片，分别送入三个独立入口的私有持有目录
    const parts = sssSplit(dek, 3, reg.policy.threshold);
    const orgs = Object.keys(reg.orgs);
    orgs.forEach((org, i) => {
      const holderEntry = this.entry(org);
      this._write(path.join(holderEntry.dir, 'shares', `${caseId}__${segment}--v${version}.json`), {
        case: caseId, segment, version, digest, x: parts[i].x, y: parts[i].y,
      }, true);
    });
    this._appendGlobal({ kind: 'seal', at: this.now, segment, version, case: caseId, digest });
    return { segment, version, digest };
  }

  _revFile(caseId, segment, version) {
    return path.join(this.p.catalog, caseId, `${segment}--v${version}.json`);
  }
  _resolveRef(reg, caseId, token) {
    const [seg, verTok] = token.includes(':') ? token.split(':') : [token, null];
    const caseDir = path.join(this.p.catalog, caseId);
    const all = fs.existsSync(caseDir)
      ? fs.readdirSync(caseDir).map((f) => this._read(path.join(caseDir, f))).filter((r) => r.case === caseId)
      : [];
    let hits = all.filter((r) => r.segment === seg || r.revision_id === token);
    if (verTok) hits = hits.filter((r) => r.version === Number(verTok.slice(1)));
    hits = hits.filter((r) => r.status === 'sealed');
    if (hits.length === 0) throw new VaultError(`范围中的 ${token} 无当前可封存版次（可能已撤回或被取代）`);
    hits.sort((a, b) => b.version - a.version);
    const r = hits[0];
    return { segment: r.segment, version: r.version, digest: r.digest };
  }

  // ----- 申请：范围绑定片段集合、精确版次、受领人、使用期限 -----

  request(entryName, { caseId, scopeTokens, ttl, renewalOf = null, addTokens = [] }) {
    const reg = this.registry();
    const entry = this.entry(entryName);
    if (entry.account.kind !== 'recipient') throw new VaultError('解封申请只能由受领人独立入口提交');
    const recipient = entry.account.recipient_id;
    if (!reg.recipients[recipient]) throw new VaultError('受领人未登记');
    if (!Number.isInteger(ttl) || ttl <= 0 || ttl > reg.policy.room_max_minutes) {
      throw new VaultError(`使用期限须为 1..${reg.policy.room_max_minutes} 分钟的整数`);
    }
    const scope = scopeTokens.map((t) => this._resolveRef(reg, caseId, t));
    const seen = new Set();
    for (const ref of scope) {
      const key = `${ref.segment}:${ref.version}`;
      if (seen.has(key)) throw new VaultError(`范围重复：${key}`);
      seen.add(key);
    }

    let kind = 'new';
    let carry = [];
    if (renewalOf) {
      kind = 'renewal';
      const evidence = this._read(path.join(this.p.outbox, renewalOf, 'evidence.json'), null);
      if (!evidence || evidence.status !== 'closed') throw new VaultError('续办只能沿用已收结申请的原范围');
      if (evidence.recipient !== recipient) throw new VaultError('续办受领人必须与原申请一致');
      const carry = [];
      for (const t of scopeTokens) {
        const ref = this._resolveRef(reg, caseId, t);
        const match = evidence.range.find((r) => r.segment === ref.segment && r.version === ref.version && r.digest === ref.digest);
        if (!match) throw new VaultError(`续办沿用片段 ${t} 与原获准范围（精确版次/摘要）不一致`);
        carry.push(ref);
      }
      const added = addTokens.map((t) => {
        const ref = this._resolveRef(reg, caseId, t);
        if (carry.some((c) => c.segment === ref.segment && c.version === ref.version)) throw new VaultError(`新增片段 ${t} 已在沿用范围内`);
        return ref;
      });
      if (added.length === 0) throw new VaultError('续办无新增片段时应直接沿用原申请，不必新建请求');
      const fullScope = [...carry, ...added];
      return this._openRequest(reg, { caseId, recipient, scope: fullScope, ttl, kind, renewalOf, carry, added });
    }
    return this._openRequest(reg, { caseId, recipient, scope, ttl, kind, carry, added: [] });
  }

  _openRequest(reg, fields) {
    const window = { start: this.now, end: this.now + fields.ttl };
    const body = {
      v: 1, case: fields.caseId, recipient: fields.recipient,
      recipient_pub_hash: shortId(reg.recipients[fields.recipient].x25519_pub),
      scope: fields.scope, window, kind: fields.kind,
      renewal_of: fields.renewalOf, carry: fields.carry, added: fields.added,
      created_at: this.now,
    };
    const id = `req-${shortId(stable(body))}-${this.now}`;
    const dir = path.join(this.p.requests, id);
    if (fs.existsSync(dir)) throw new VaultError('申请已存在');
    fs.mkdirSync(path.join(dir, 'consents'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'releases'), { recursive: true });
    this._write(path.join(dir, 'request.json'), body);
    this._write(path.join(dir, 'events.log'), []);
    this._event(id, 'request-created', body);
    return { id, ...body };
  }

  _loadRequest(id) {
    const dir = path.join(this.p.requests, id);
    return {
      dir,
      req: this._read(path.join(dir, 'request.json')),
      events: this._read(path.join(dir, 'events.log')),
    };
  }
  _event(id, kind, body) {
    const file = path.join(this.p.requests, id, 'events.log');
    const events = this._read(file, []);
    const prev = events.length ? events[events.length - 1].head : null;
    const line = { seq: events.length, at: this.now, kind, prev, body_sha: shaHex(stable(body || {})) };
    line.head = shaHex(stable(line));
    events.push(line);
    this._write(file, events);
    return line;
  }
  _appendGlobal(body) {
    const file = path.join(this.root, 'history.log');
    const lines = this._read(file, []);
    const prev = lines.length ? lines[lines.length - 1].head : null;
    const line = { seq: lines.length, ...body, prev, body_sha: shaHex(stable(body)) };
    line.head = shaHex(stable(line));
    lines.push(line);
    this._write(file, lines);
  }

  fingerprint(req) {
    return stable({
      request_id: req.id, case: req.case, recipient: req.recipient,
      recipient_pub_hash: req.recipient_pub_hash, scope: req.scope,
      window: req.window, kind: req.kind, renewal_of: req.renewal_of,
    });
  }

  // ----- 同意：独立角色对精确范围签名，跨请求不可凑用 -----

  consent(entryName, requestId, scopeTokens = null) {
    const reg = this.registry();
    const entry = this.entry(entryName);
    if (entry.account.kind !== 'custodian') throw new VaultError('只有保管方角色可以作出同意');
    const { req } = this._loadRequest(requestId);
    const acc = this._activeAccount(reg, entry.account.org, entry.account.account_id);
    const covered = scopeTokens
      ? scopeTokens.map((t) => {
        const ref = this._resolveRef(reg, req.case, t);
        if (!req.scope.some((s) => s.segment === ref.segment && s.version === ref.version && s.digest === ref.digest)) {
          throw new VaultError(`部分同意范围 ${t} 不在申请内`);
        }
        return ref;
      })
      : req.scope;

    const fp = this.fingerprint({ ...req, id: requestId });
    const sig = edSign(entry.keys.privPem, fp + '|' + stable(covered));
    const record = {
      request_id: requestId, org: entry.account.org, account: acc.id, holder: acc.holder,
      covered, fingerprint: shaHex(fp), sig, at: this.now,
    };
    const file = path.join(this._loadRequest(requestId).dir, 'consents', `${entry.account.org}--${acc.id}.json`);
    if (fs.existsSync(file)) throw new VaultError('该入口对此申请已作出同意，禁止重复登记');
    this._write(file, record);
    this._event(requestId, 'consent', { org: record.org, account: record.account, covered: record.covered });
    return record;
  }

  _validConsents(reg, req, requestId) {
    const dir = path.join(this.p.requests, requestId, 'consents');
    if (!fs.existsSync(dir)) return [];
    const fp = this.fingerprint({ ...req, id: requestId });
    const out = [];
    for (const f of fs.readdirSync(dir)) {
      const c = this._read(path.join(dir, f));
      if (c.request_id !== requestId) continue; // 结构隔离：外请求材料不得搭便车
      if (c.fingerprint !== shaHex(fp)) continue; // 申请被改动即失效
      const acc = reg.orgs[c.org]?.accounts.find((a) => a.id === c.account);
      if (!acc) continue;
      if (!edVerify(acc.ed25519_pub, fp + '|' + stable(c.covered), c.sig)) continue;
      out.push({ ...c, account_active: acc.status === 'active' });
    }
    return out;
  }

  // 逐片段判定同意门槛：按组织计票，同组织新旧账户不得凑数；archive 必须参与
  _quorum(reg, req, requestId) {
    const consents = this._validConsents(reg, req, requestId);
    const result = new Map();
    for (const ref of req.scope) {
      const orgs = new Map(); // org -> {account, active}
      for (const c of consents) {
        const covers = c.covered.some((r) => r.segment === ref.segment && r.version === ref.version && r.digest === ref.digest);
        if (!covers) continue;
        const prev = orgs.get(c.org);
        // 同一组织槽只计一票，新旧账户不能叠加
        if (!prev || (prev.active === false && c.account_active)) orgs.set(c.org, { account: c.account, active: c.account_active });
      }
      // 续办沿用：精确版次/摘要与已收结原范围一致的片段，引用原证据，不再需要新同意
      const carried = req.carry?.some((r) => r.segment === ref.segment && r.version === ref.version && r.digest === ref.digest);
      const activeOrgs = [...orgs].filter(([, v]) => v.active).map(([o]) => o);
      const hasRequired = reg.policy.required.every((o) => activeOrgs.includes(o));
      const enough = new Set(activeOrgs).size >= reg.policy.threshold && hasRequired;
      result.set(`${ref.segment}:${ref.version}`, {
        active_orgs: activeOrgs,
        quorum: enough || carried,
        carried: Boolean(carried),
        reason: enough || carried ? null : '有效同意不足 2 个独立组织（archive 必须参与）',
      });
    }
    return result;
  }

  // ----- 会签释放分片：只进请求工作区，绝不进普通档案区 -----

  release(entryName, requestId, token) {
    const reg = this.registry();
    const entry = this.entry(entryName);
    if (entry.account.kind !== 'custodian') throw new VaultError('只有保管方可以释放分片');
    const { req, dir } = this._loadRequest(requestId);
    if (this.now >= req.window.end) throw new VaultError('申请使用期限已到（到期分钟不计入有效时段），请重新申请');
    const acc = this._activeAccount(reg, entry.account.org, entry.account.account_id);
    const ref = this._resolveRef(reg, req.case, token);
    const pinned = req.scope.find((s) => s.segment === ref.segment && s.version === ref.version);
    if (!pinned) throw new VaultError(`片段 ${token} 不在本申请范围内，拒绝搭便车`);
    const revision = this._read(this._revFile(req.case, pinned.segment, pinned.version));
    if (revision.digest !== pinned.digest) throw new VaultError('封存摘要与申请绑定值不一致，拒绝释放');
    if (revision.status === 'withdrawn') throw new VaultError(`片段 ${pinned.segment} v${pinned.version} 封存摘要已撤回，须对替换密文重新征得同意`);
    if (revision.status !== 'sealed') throw new VaultError(`片段版次状态为 ${revision.status}，不可会签`);

    const q = this._quorum(reg, req, requestId).get(`${pinned.segment}:${pinned.version}`);
    if (!q.quorum) throw new VaultError(`同意门槛未满足：${q.reason}`);
    const carried = Boolean(req.carry?.some((r) => r.segment === pinned.segment && r.version === pinned.version && r.digest === pinned.digest));
    if (carried) {
      // 沿用片段：复核出库存档原范围后，仅 archive 当期有效角色单方释放即可
      const evidence = this._read(path.join(this.p.outbox, req.renewal_of, 'evidence.json'));
      if (evidence.status !== 'closed' || !evidence.range.some((r) => r.digest === pinned.digest) || !evidence.pickup) {
        throw new VaultError('沿用片段缺少已完成解封的原证据');
      }
      if (entry.account.org !== 'archive') throw new VaultError('沿用片段只接受 archive 当期角色的续办释放');
    }

    const shareFile = path.join(entry.dir, 'shares', `${req.case}__${pinned.segment}--v${pinned.version}.json`);
    const share = this._read(shareFile);
    if (share.digest !== pinned.digest) throw new VaultError('持有分片与封存摘要不匹配');
    const releaseBody = stable({ request_id: requestId, org: entry.account.org, account: acc.id, ref: pinned, x: share.x });
    const sig = edSign(entry.keys.privPem, releaseBody);
    const record = {
      request_id: requestId, org: entry.account.org, account: acc.id,
      ref: pinned, x: share.x, y: share.y, sig, at: this.now,
    };
    const out = path.join(dir, 'releases', `${entry.account.org}--${pinned.segment}--v${pinned.version}.json`);
    if (fs.existsSync(out)) throw new VaultError('该组织已释放此片段分片');
    this._write(out, record, true); // 0600，且位于 requests/ 工作区而非 catalog/
    this._event(requestId, 'share-release', { org: record.org, ref: pinned, share_sha: shaHex(record.y) });
    return { org: record.org, ref: pinned };
  }

  // ----- 解封执行：重建 DEK 不出边界，派生一次性密钥后定向封装给受领人 -----

  unseal(requestId) {
    const reg = this.registry();
    const { req, dir } = this._loadRequest(requestId);
    if (this.now >= req.window.end) throw new VaultError('使用期限已到，解封中止；请重新申请或续办');
    const quorum = this._quorum(reg, req, requestId);
    const rdir = path.join(dir, 'releases');
    const payload = [];
    const blocked = [];

    for (const ref of req.scope) {
      const key = `${ref.segment}:${ref.version}`;
      const revision = this._read(this._revFile(req.case, ref.segment, ref.version));
      if (revision.status === 'withdrawn') { blocked.push({ ref, reason: '封存摘要已撤回，替换密文须重新征得同意' }); continue; }
      if (revision.digest !== ref.digest) { blocked.push({ ref, reason: '摘要不匹配（密文可能已被替换）' }); continue; }
      const q = quorum.get(key);
      if (!q.quorum) { blocked.push({ ref, reason: q.reason }); continue; }

      const releases = fs.readdirSync(rdir)
        .map((f) => this._read(path.join(rdir, f)))
        .filter((r) => r.request_id === requestId && r.ref.segment === ref.segment && r.ref.version === ref.version && r.ref.digest === ref.digest);
      const orgSeen = new Map();
      for (const r of releases) {
        const acc = reg.orgs[r.org]?.accounts.find((a) => a.id === r.account);
        const body = stable({ request_id: requestId, org: r.org, account: r.account, ref: r.ref, x: r.x });
        if (!acc || acc.status !== 'active' || !edVerify(acc.ed25519_pub, body, r.sig)) continue;
        if (!orgSeen.has(r.org)) orgSeen.set(r.org, r); // 同组织多账户只算一份
      }
      const parts = [...orgSeen.values()];
      const archivePart = parts.find((r) => r.org === 'archive');
      const other = parts.find((r) => r.org !== 'archive');
      let useParts;
      if (q.carried) {
        // 续办沿用：archive 单方分片 + 原出库存档中的另一分片证据
        if (!archivePart) { blocked.push({ ref, reason: '沿用片段缺少 archive 当期角色释放' }); continue; }
        const oldEvidence = this._read(path.join(this.p.outbox, req.renewal_of, 'evidence.json'));
        const oldRelease = oldEvidence.release_evidence.find((r) => r.ref.digest === ref.digest && r.org !== 'archive');
        if (!oldRelease) { blocked.push({ ref, reason: '原出库存档缺少第二分片释放证据' }); continue; }
        const oldAcc = reg.orgs[oldRelease.org].accounts.find((a) => a.id === oldRelease.account);
        const oldBody = stable({ request_id: oldRelease.request_id, org: oldRelease.org, account: oldRelease.account, ref: oldRelease.ref, x: oldRelease.x });
        if (!oldAcc || !edVerify(oldAcc.ed25519_pub, oldBody, oldRelease.sig)) { blocked.push({ ref, reason: '原分片释放证据签名无效' }); continue; }
        const heldShare = this._read(path.join(this.p.entries, oldRelease.org, 'shares',
          `${req.case}__${ref.segment}--v${ref.version}.json`));
        if (shaHex(heldShare.y) !== oldRelease.share_sha || heldShare.x !== oldRelease.x) {
          blocked.push({ ref, reason: '持有分片与原释放证据摘要不一致' }); continue;
        }
        useParts = [{ x: archivePart.x, y: archivePart.y }, { x: heldShare.x, y: heldShare.y }];
      } else {
        if (!archivePart || !other) {
          blocked.push({ ref, reason: `会签分片不足：需要 archive 与另一组织各一份（现有 ${[...orgSeen.keys()].join('、') || '无'}）` });
          continue;
        }
        useParts = [{ x: archivePart.x, y: archivePart.y }, { x: other.x, y: other.y }];
      }
      let dek;
      try { dek = sssCombine(useParts); }
      catch (e) { blocked.push({ ref, reason: e.message }); continue; }

      const expected = gcmOpen(dek, revision.cipher, stable({ segment: ref.segment, version: ref.version, case: req.case }));
      if (shaHex(expected) !== revision.plaintext_hash) { blocked.push({ ref, reason: '重建密钥无法打开原密文' }); continue; }

      // 每次解封为每个片段生成一次性内容密钥：受领人拿不到长期 DEK，
      // 一次性密钥随定向包裹流转，旧包裹不可重开、换请求不可复用。
      const oneTimeKey = crypto.randomBytes(32);
      const inner = gcmSeal(oneTimeKey, expected, stable({ request_id: requestId, ref }));
      inner.key_fingerprint = shaHex(oneTimeKey);
      payload.push({ ref, inner, key: b64(oneTimeKey) });
    }

    if (payload.length === 0) throw new VaultError(`没有任何片段可解封：${JSON.stringify(blocked, null, 2)}`);
    const aad = stable({ request_id: requestId, recipient: req.recipient, window: req.window, includes: payload.map((x) => x.ref) });
    const envelope = xSeal(reg.recipients[req.recipient].x25519_pub, stable(payload), aad);
    const pkg = { request_id: requestId, recipient: req.recipient, aad_digest: shaHex(aad), includes: payload.map((x) => x.ref), envelope, created_at: this.now };
    this._write(path.join(dir, 'package.json'), pkg);
    this._event(requestId, 'unsealed', { includes: pkg.includes, blocked, package_sha: shaHex(stable(pkg)) });
    return { opened: pkg.includes, blocked };
  }

  // ----- 受领人领件：独立入口，期限内才能打开 -----

  pickup(entryName, requestId) {
    const reg = this.registry();
    const entry = this.entry(entryName);
    if (entry.account.kind !== 'recipient') throw new VaultError('领件只能由受领人入口执行');
    const { req, dir } = this._loadRequest(requestId);
    if (entry.account.recipient_id !== req.recipient) throw new VaultError('该包裹定向给其他受领人');
    if (this.now >= req.window.end) throw new VaultError('已超过使用期限（到期分钟不计入），拒绝领件');
    const pkg = this._read(path.join(dir, 'package.json'));
    const aad = stable({ request_id: requestId, recipient: req.recipient, window: req.window, includes: pkg.includes });
    if (pkg.aad_digest !== shaHex(aad)) throw new VaultError('包裹范围证明被改动');
    const payload = JSON.parse(xOpen(entry.keys.seal.privPem, pkg.envelope, aad).toString('utf8'));
    const inbox = path.join(entry.dir, 'inbox', requestId);
    fs.mkdirSync(inbox, { recursive: true });
    const opened = [];
    for (const item of payload) {
      if (!req.scope.some((s) => s.segment === item.ref.segment && s.version === item.ref.version && s.digest === item.ref.digest)) {
        throw new VaultError('包裹含申请范围外片段，拒绝接收');
      }
      const revision = this._read(this._revFile(req.case, item.ref.segment, item.ref.version));
      const oneTimeKey = unb64(item.key);
      if (shaHex(oneTimeKey) !== item.inner.key_fingerprint) throw new VaultError('一次性密钥材料完整性不符');
      const text = gcmOpen(oneTimeKey, item.inner, stable({ request_id: requestId, ref: item.ref }));
      if (shaHex(text) !== revision.plaintext_hash) throw new VaultError('解密内容与封存摘要不一致');
      // 仅受领人独立入口的收件箱出现明文；普通索引与档案区始终无正文
      this._secret(path.join(inbox, `${item.ref.segment}--v${item.ref.version}.txt`), text.toString('utf8'));
      opened.push(item.ref);
    }
    // 受领人签收（Ed25519 回执）
    const receiptBody = stable({ request_id: requestId, recipient: req.recipient, opened, at: this.now });
    const receipt = edSign(entry.keys.sign.privPem, receiptBody);
    this._write(path.join(dir, 'receipt.json'), { body: JSON.parse(receiptBody), sig: receipt });
    this._event(requestId, 'pickup', { recipient: req.recipient, opened, receipt_sha: shaHex(receipt) });
    return { opened, inbox };
  }

  // ----- 收结：粉碎可用材料，出库存档留范围证明与访问证据 -----

  close(requestId) {
    const reg = this.registry();
    const { req, dir, events } = this._loadRequest(requestId);
    const rdir = path.join(dir, 'releases');
    const releaseEvidence = fs.existsSync(rdir) ? fs.readdirSync(rdir).map((f) => {
      const r = this._read(path.join(rdir, f));
      const ev = { request_id: r.request_id, org: r.org, account: r.account, ref: r.ref, x: r.x, share_sha: shaHex(r.y), sig: r.sig, at: r.at };
      return ev;
    }) : [];
    // 粉碎分片与任何可用密钥材料
    if (fs.existsSync(rdir)) for (const f of fs.readdirSync(rdir)) fs.rmSync(path.join(rdir, f));
    const consents = fs.existsSync(path.join(dir, 'consents'))
      ? fs.readdirSync(path.join(dir, 'consents')).map((f) => this._read(path.join(dir, 'consents', f))) : [];

    const rangeRoot = shaHex(stable(req.scope));
    const pkgFile = path.join(dir, 'package.json');
    const pkg = fs.existsSync(pkgFile) ? this._read(pkgFile) : null;
    const receipt = this._read(path.join(dir, 'receipt.json'), null);
    const evidence = {
      request_id: requestId,
      case: req.case,
      recipient: req.recipient,
      window: req.window,
      kind: req.kind,
      renewal_of: req.renewal_of,
      range: req.scope,
      range_root: rangeRoot.toString('hex'),
      consents,
      release_evidence: releaseEvidence,
      package: pkg ? { includes: pkg.includes, digest: shaHex(stable(pkg)), aad_digest: pkg.aad_digest } : null,
      pickup: receipt,
      events_head: events[events.length - 1]?.head ?? null,
      closed_at: this.now,
      status: 'closed',
    };
    const outDir = path.join(this.p.outbox, requestId);
    fs.mkdirSync(outDir, { recursive: true });
    if (pkg) { this._write(path.join(outDir, 'package.json'), pkg); fs.rmSync(pkgFile); }
    this._write(path.join(outDir, 'evidence.json'), evidence);
    this._event(requestId, 'closed', { range_root: evidence.range_root });
    this._appendGlobal({ kind: 'close', at: this.now, request: requestId, range_root: evidence.range_root });
    return evidence;
  }

  verifyOutbox(requestId) {
    const reg = this.registry();
    const ev = this._read(path.join(this.p.outbox, requestId, 'evidence.json'));
    const errors = [];
    if (shaHex(stable(ev.range)).toString('hex') !== ev.range_root) errors.push('范围证明根不匹配');
    for (const c of ev.consents) {
      const acc = reg.orgs[c.org]?.accounts.find((a) => a.id === c.account);
      if (!acc) { errors.push(`同意账户未知：${c.account}`); continue; }
      const fp = stable({
        request_id: c.request_id, case: ev.case, recipient: ev.recipient,
        recipient_pub_hash: shortId(reg.recipients[ev.recipient].x25519_pub),
        scope: ev.range, window: ev.window, kind: ev.kind, renewal_of: ev.renewal_of,
      });
      if (c.fingerprint !== shaHex(fp) || !edVerify(acc.ed25519_pub, fp + '|' + stable(c.covered), c.sig)) {
        errors.push(`同意签名无效：${c.org}/${c.account}`);
      }
    }
    for (const r of ev.release_evidence) {
      const acc = reg.orgs[r.org]?.accounts.find((a) => a.id === r.account);
      const body = stable({ request_id: r.request_id, org: r.org, account: r.account, ref: r.ref, x: r.x });
      if (!acc || !edVerify(acc.ed25519_pub, body, r.sig)) errors.push(`分片释放证据无效：${r.org}/${r.account}`);
    }
    if (ev.pickup) {
      const receiptBody = stable({ request_id: requestId, recipient: ev.recipient, opened: ev.pickup.body.opened, at: ev.pickup.body.at });
      const pub = reg.recipients[ev.recipient].ed25519_pub;
      if (!edVerify(pub, receiptBody, ev.pickup.sig)) errors.push('领件签收无效');
    }
    if (ev.package && shaHex(stable(this._read(path.join(this.p.outbox, requestId, 'package.json')))) !== ev.package.digest) {
      errors.push('出库存放的包裹与证据摘要不一致');
    }
    return { ok: errors.length === 0, errors, evidence: ev };
  }

  // ----- 人事轮换：受理中申请须按新有效角色复核，已完成事实留存 -----

  rotate(org, fromHolder, toHolder, newEntryName) {
    const reg = this.registry();
    const slot = reg.orgs[org];
    const oldId = slot.current;
    const old = slot.accounts.find((a) => a.id === oldId);
    if (old.holder !== fromHolder) throw new VaultError(`离任人与登记册不符：${old.holder} ≠ ${fromHolder}`);
    if (old.status !== 'active') throw new VaultError('当前账户已离任');
    const keys = edKeygen();
    const newId = `${org}-${slot.accounts.length + 1}`;
    this._write(path.join(this.p.entries, newEntryName, 'account.json'), {
      kind: 'custodian', org, account_id: newId, holder: toHolder, successor_holder: null,
    });
    this._secret(path.join(this.p.entries, newEntryName, 'keys.json'), JSON.stringify(keys, null, 2));
    const shareSrc = path.join(this.p.entries, org, 'shares');
    const shareDst = path.join(this.p.entries, newEntryName, 'shares');
    fs.mkdirSync(shareDst, { recursive: true });
    // 新任继承分片持有（独立目录副本），旧入口的密钥另行保留但登记为失效
    if (fs.existsSync(shareSrc)) for (const f of fs.readdirSync(shareSrc)) fs.copyFileSync(path.join(shareSrc, f), path.join(shareDst, f));
    old.status = 'revoked';
    old.revoked_at = this.now;
    old.successor = newId;
    slot.accounts.push({ id: newId, holder: toHolder, status: 'active', since: this.now, revoked_at: null, successor: null, ed25519_pub: keys.pubPem });
    slot.current = newId;
    reg.history.push({ kind: 'rotate', at: this.now, org, from: oldId, to: newId });
    this._saveRegistry(reg);
    this._appendGlobal({ kind: 'rotate', at: this.now, org, from: oldId, to: newId });
    return { org, old: oldId, now: newId };
  }

  withdraw(caseId, segment, version) {
    const reg = this.registry();
    const file = this._revFile(caseId, segment, version);
    const rev = this._read(file);
    if (rev.status === 'withdrawn') throw new VaultError('该摘要已撤回');
    rev.status = 'withdrawn';
    rev.withdrawn_at = this.now;
    this._write(file, rev);
    reg.history.push({ kind: 'withdraw', at: this.now, case: caseId, segment, version, digest: rev.digest });
    this._saveRegistry(reg);
    this._appendGlobal({ kind: 'withdraw', at: this.now, case: caseId, segment, version, digest: rev.digest });
    return rev;
  }

  // ----- 普通索引：可办范围 / 已打开编号 / 须重新征得同意及原因 -----

  index(caseId = null) {
    const reg = this.registry();
    const current = [];
    const reconsent = [];
    if (fs.existsSync(this.p.catalog)) {
      for (const c of fs.readdirSync(this.p.catalog)) {
        if (caseId && c !== caseId) continue;
        for (const f of fs.readdirSync(path.join(this.p.catalog, c))) {
          const r = this._read(path.join(this.p.catalog, c, f));
          const item = { case: r.case, segment: r.segment, version: r.version, digest: r.digest.slice(0, 12), status: r.status };
          if (r.status === 'sealed') current.push(item);
          else reconsent.push({ ...item, reason: r.status === 'withdrawn' ? `封存摘要已于第 ${r.withdrawn_at} 分钟撤回，替换密文须重新征得同意` : `已被 v${r.replaced_by.version} 取代，旧版次同意不自动适用` });
        }
      }
    }
    const requests = [];
    if (fs.existsSync(this.p.requests)) {
      for (const id of fs.readdirSync(this.p.requests)) {
        const { req } = this._loadRequest(id);
        const q = this._quorum(reg, req, id);
        const perFragment = [...q.entries()].map(([k, val]) => ({ fragment: k, quorum: val.quorum, carried: val.carried, active_orgs: val.active_orgs, reason: val.reason }));
        const expired = this.now >= req.window.end;
        requests.push({ id, case: req.case, recipient: req.recipient, window: req.window, expired, kind: req.kind, fragments: perFragment });
        if (expired) for (const ref of req.scope) reconsent.push({ case: req.case, segment: ref.segment, version: ref.version, digest: ref.digest.slice(0, 12), status: 'request-expired', reason: `使用期限于第 ${req.window.end} 分钟截止（到期分钟不计入），须重新征得同意` });
      }
    }
    const opened = [];
    if (fs.existsSync(this.p.outbox)) {
      for (const id of fs.readdirSync(this.p.outbox)) {
        const ev = this._read(path.join(this.p.outbox, id, 'evidence.json'));
        if (ev.pickup) opened.push({ request: id, recipient: ev.recipient, opened: ev.pickup.body.opened, at: ev.pickup.body.at });
      }
    }
    return { now: this.now, current_actionable: current, requests, previously_opened: opened, reconsent_required: dedupe(reconsent) };
  }

  listRequests() {
    if (!fs.existsSync(this.p.requests)) return [];
    return fs.readdirSync(this.p.requests).map((id) => {
      const { req } = this._loadRequest(id);
      return { id, case: req.case, recipient: req.recipient, scope: req.scope, window: req.window, kind: req.kind };
    });
  }
}

function dedupe(items) {
  const seen = new Set();
  const out = [];
  for (const it of items) {
    const k = stable(it);
    if (!seen.has(k)) { seen.add(k); out.push(it); }
  }
  return out;
}

module.exports = { Vault, VaultError, edKeygen, edSign, edVerify, xKeygen, xSeal, xOpen, gcmSeal, gcmOpen, sssSplit, sssCombine, stable, shaHex, shortId };
