// LogiDeal v0.1 — connector 三道闸测试（NFT-SPEC §5，D-23：注册表 per-wallet）
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { postQuest, acceptQuest, submitEvidence, settleQuest, createWallet, openWalletHost } from '../src/index.js';
import { ConnectorRegistry, QUARANTINE } from '../src/connector.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-conn-'));
const file = join(root, 'a.png');
writeFileSync(file, 'bytes');

// D-23：钱包 = 账号；connector 注册表按钱包实例化（connectors.json 在钱包目录内）
const w = createWallet(root, 'trader');
const host = openWalletHost(root);
const s = host.resolve('trader');
const reg = s.registry;

// 0. 注册表落位在钱包目录内（per-wallet 实例化）
assert.ok(reg.file.includes(w.walletId), 'connectors.json lives inside the wallet dir');

// 1. 注册 + 正常经 connector 发起委托
reg.register({ id: 'c1', name: 'FriendlyMarket' });
const d1 = await postQuest(s.store, { client: w.walletId, title: 't', filePath: file, faceValue: '1 图片币', connector: 'c1', connectors: reg });
assert.equal(d1.connector, 'c1');

// 2. 未注册 connector：默认开放模式放行；开启 allowlist 模式后拦截
const d2 = await postQuest(s.store, { client: w.walletId, title: 't', filePath: file, faceValue: '1 图片币', connector: 'ghost', connectors: reg });
assert.equal(d2.connector, 'ghost');
reg.setAllowlistMode(true);
await assert.rejects(() => postQuest(s.store, { client: w.walletId, title: 't', filePath: file, faceValue: '1 图片币', connector: 'ghost', connectors: reg }), /not registered/);

// 3. 手动黑名单：deny 后被拒，且不能再注册
reg.setAllowlistMode(false);
reg.deny('c1', 'suspicious behavior');
await assert.rejects(() => postQuest(s.store, { client: w.walletId, title: 't', filePath: file, faceValue: '1 图片币', connector: 'c1', connectors: reg }), /DENIED/);
assert.throws(() => reg.register({ id: 'c1', name: 'x' }), /denylisted/);

// 4. 自动隔离：构造一个 AML 标记率超阈值的 connector
reg.register({ id: 'c2', name: 'SketchyBot' });
for (let i = 0; i < QUARANTINE.MIN_DEALS; i++) {
  const d = await postQuest(s.store, { client: w.walletId, title: 't', filePath: file, faceValue: '1 图片币', connector: 'c2', connectors: reg });
  acceptQuest(s.store, d.id, w.walletId + '-hero'); // 直连核心测试：另一名字当受托方（不涉钱包镜像）
  submitEvidence(s.store, d.id, w.walletId + '-hero', 'fulfilled');
  const done = await settleQuest(s.store, d.id, 'mock');
  // 人为注入 AML 标记模拟可疑行为（mock 裁决器本身不产出标记）
  done.record.amlFlags = ['pass_through'];
}
const quarantined = reg.autoQuarantine(s.store);
assert.deepEqual(quarantined, ['c2']);
await assert.rejects(() => postQuest(s.store, { client: w.walletId, title: 't', filePath: file, faceValue: '1 图片币', connector: 'c2', connectors: reg }), /QUARANTINED/);

// 5. 人工复核恢复
reg.reinstate('c2');
const dOK = await postQuest(s.store, { client: w.walletId, title: 't', filePath: file, faceValue: '1 图片币', connector: 'c2', connectors: reg });
assert.equal(dOK.connector, 'c2');

console.log('✅ connector gates passed (per-wallet registry/register/allowlist/deny/auto-quarantine/reinstate)');
rmSync(root, { recursive: true, force: true });
