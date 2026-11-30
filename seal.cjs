#!/usr/bin/env node
'use strict';

// 分权封存案卷的本地交互入口。每个保管方/受领人使用独立 entry 目录处理请求。
// 全局时钟由 --now（相对分钟）显式驱动，到期分钟不计入有效时段。

const fs = require('node:fs');
const path = require('node:path');
const { Vault, VaultError } = require('./vault.cjs');

function parseFlags(argv, defs) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      if (defs[key] === 'bool') out[key] = true;
      else out[key] = argv[++i];
    } else out._.push(a);
  }
  return out;
}

function ok(obj) { console.log(JSON.stringify({ ok: true, ...obj }, null, 2)); }
function fail(err) {
  console.error(JSON.stringify({ ok: false, error: err instanceof VaultError ? err.message : String(err?.message || err) }, null, 2));
  process.exitCode = 1;
}

function loadSegments(segmentsPath) {
  const rows = JSON.parse(fs.readFileSync(segmentsPath, 'utf8'));
  const byId = new Map(rows.map((r) => [r.id, r]));
  return { rows, byId };
}

function run(vault, cmd, flags) {
  const e = flags.entry;
  switch (cmd) {
    case 'seal': {
      const { byId } = loadSegments(flags.segments);
      const rec = byId.get(flags.segment);
      if (!rec) throw new VaultError(`资料中无片段编号 ${flags.segment}`);
      return { sealed: vault.seal(e, rec) };
    }
    case 'request': {
      const scope = flags.scope.split(',').map((s) => s.trim()).filter(Boolean);
      const args = { caseId: flags.case, scopeTokens: scope, ttl: Number(flags.ttl) };
      if (flags.renewal) Object.assign(args, { renewalOf: flags.renewal, addTokens: (flags.add || '').split(',').map((s) => s.trim()).filter(Boolean) });
      return vault.request(e, args);
    }
    case 'consent':
      return { consent: vault.consent(e, flags.request, flags.scope ? flags.scope.split(',').map((s) => s.trim()) : null) };
    case 'release':
      return { release: vault.release(e, flags.request, flags.segment) };
    case 'unseal':
      return vault.unseal(flags.request);
    case 'pickup':
      return vault.pickup(e, flags.request);
    case 'close':
      return { evidence: vault.close(flags.request) };
    case 'verify':
      return vault.verifyOutbox(flags.request);
    case 'rotate':
      return vault.rotate(flags.org, flags.from, flags.to, flags.entry);
    case 'withdraw':
      return { withdrawn: vault.withdraw(flags.case, flags.segment, Number(flags.version)) };
    case 'index':
      return vault.index(flags.case || null);
    case 'requests':
      return { requests: vault.listRequests() };
    case 'entries':
      return { entries: vault.listEntries() };
    case 'inbox': {
      const dir = path.join(vault.root, 'entries', e, 'inbox', flags.request);
      if (!fs.existsSync(dir)) throw new VaultError('收件箱无此请求');
      const files = fs.readdirSync(dir);
      return { inbox: Object.fromEntries(files.map((f) => [f, fs.readFileSync(path.join(dir, f), 'utf8')])) };
    }
    default:
      throw new VaultError(`未知命令：${cmd}`);
  }
}

const HELP = `
命令（全局参数 --vault <目录> --now <分钟> [--entry <独立入口>]）：
  init        --custodians <custodians.json>           建立案卷库与各方独立持钥入口
  seal        --entry archive --segments <segments.json> --segment <资料编号>
  request     --entry review-4 --case <案卷号> --scope s1,s2:v2 --ttl <1..20>
              [--renewal <原请求号> --add s3]
  consent     --entry <archive|sponsor|safety> --request <请求号> [--scope s1]
  release     --entry <组织入口> --request <请求号> --segment <s1 或 s1:v1>
  unseal      --request <请求号>                        解封台执行（不持有任何入口私钥也可运行）
  pickup      --entry review-4 --request <请求号>       受领人独立入口领件并解密
  close       --request <请求号>                        粉碎分片，出库存档
  verify      --request <请求号>                        验证出库存档范围证明与访问证据
  rotate      --org archive --from <离任人> --to <接任人> --entry <新入口名>
  withdraw    --case <案卷号> --segment s2 --version 1  撤回封存摘要
  index       [--case <案卷号>]                         普通索引（无正文/无密钥材料）
  requests                                            列出受理中请求
  entries                                             列出独立入口
  inbox       --entry review-4 --request <请求号>      查看受领人收件箱明文（演练）
交互模式：不加子命令时进入 shell，可先 use <入口> 设定默认入口，用 now <分钟> 拨钟，exit 退出。
`;

async function shell(vaultRoot) {
  const readline = require('node:readline');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  let entry = null;
  let now = 0;
  const prompt = () => process.stdout.write(`[now=${now} entry=${entry || '-'}] `);
  console.log('案卷交互台（输入 help 查看命令，exit 退出）');
  prompt();
  rl.on('line', (raw) => {
    const line = raw.trim();
    if (!line) return prompt();
    if (line === 'exit' || line === 'quit') { rl.close(); return; }
    if (line === 'help') { console.log(HELP); return prompt(); }
    if (line.startsWith('use ')) { entry = line.slice(4).trim(); return prompt(); }
    if (line.startsWith('now ')) { now = Number(line.slice(4).trim()); return prompt(); }
    const tokens = line.split(/\s+/);
    const flags = parseFlags(tokens.slice(1), { vault: 's', now: 's', entry: 's', case: 's', segments: 's',
      segment: 's', scope: 's', ttl: 's', request: 's', renewal: 's', add: 's', org: 's', from: 's', to: 's',
      version: 's', custodians: 's' });
    const vault = new Vault(vaultRoot, now);
    if (entry && flags.entry === undefined) flags.entry = entry;
    try {
      if (tokens[0] === 'init') ok({ initialized: Vault.init(vaultRoot, flags.custodians).root });
      else console.log(JSON.stringify(run(vault, tokens[0], flags), null, 2));
    } catch (err) { fail(err); }
    prompt();
  });
  await new Promise((resolve) => rl.on('close', resolve));
}

(async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) { console.log(HELP); return; }
  const cmd = argv[0];
  const flags = parseFlags(argv.slice(1), { vault: 's', now: 's', entry: 's', case: 's', segments: 's',
    segment: 's', scope: 's', ttl: 's', request: 's', renewal: 's', add: 's', org: 's', from: 's', to: 's',
    version: 's', custodians: 's' });
  const vaultRoot = flags.vault || path.join(process.cwd(), 'vault-data');
  if (cmd === 'shell') return shell(vaultRoot);
  const vault = new Vault(vaultRoot, Number(flags.now || 0));
  try {
    if (cmd === 'init') ok({ initialized: Vault.init(vaultRoot, flags.custodians || path.join(process.cwd(), 'records', 'custodians.json')).root });
    else if (cmd === 'help') console.log(HELP);
    else ok(await run(vault, cmd, flags));
  } catch (err) { fail(err); }
}());
