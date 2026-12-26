// LogiDeal v0.2 期一 — 双机互证（文件兜底）端到端测试
// 两台「机器」= 两个互不相干的临时目录 + 两套钱包，任何数据都不共享，只通过卡片文本传递。
// 覆盖：完整一单 / 篡改 / 冒名 / 未互认 / 换公钥 / 重复导入 / 冲突 / 未知单号
import { strict as assert } from 'node:assert';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, postQuest, acceptQuest, relinquishQuest, submitEvidence, deliverQuest, settleQuest, refundQuest, createWallet,
} from '../src/index.js';
import {
  makePairCard, addPeerFromCard, readPeers,
  makeDealCard, importDealCard, makeAcceptCard, importAcceptCard,
  makeEvidenceCard, importEvidenceCard, makeVerdictCard, importVerdictCard,
  makeConfirmCard, importConfirmCard, makeRevocationCard, importRevocationCard,
  importCard, CARD_TYPES, signCanonical, bodyHash,
} from '../src/peer.js';
import { revokeAgentAuthority, activeAuthorityRevocations, authorityRevocationPayload } from '../src/deal.js';
import { sign as walletSign, publicKeyB64 } from '../src/index.js';

const rootA = mkdtempSync(join(tmpdir(), 'logideal-peer-a-'));
const rootB = mkdtempSync(join(tmpdir(), 'logideal-peer-b-'));

try {
  const alice = createWallet(rootA, 'alice');   // 机器 A：委托方
  const bob = createWallet(rootB, 'bob');       // 机器 B：受托方
  const storeA = new DealStore(alice.dir);
  const storeB = new DealStore(bob.dir);
  const money = join(rootA, 'money.png');
  writeFileSync(money, Buffer.from('peer-test-money-bytes'));
  // D-46：一张真正的小 PNG 缩略图（只用来验「预览随卡走且可复算」）
  const thumb = Buffer.alloc(24);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(thumb, 0);
  thumb.writeUInt32BE(13, 8); thumb.write('IHDR', 12, 'ascii');
  thumb.writeUInt32BE(40, 16); thumb.writeUInt32BE(30, 20);
  const thumbPath = join(rootA, 'thumb.png');
  writeFileSync(thumbPath, thumb);

  // ===== 1. 名片互认（唯一不需要已互认就能收的卡片）=====
  assert.deepEqual(readPeers(alice), {}, 'A has no peers before pairing');
  const peerA = addPeerFromCard(alice, makePairCard(bob));
  assert.equal(peerA.walletId, bob.walletId, 'A learned B');
  const peerB = addPeerFromCard(bob, makePairCard(alice));
  assert.equal(peerB.walletId, alice.walletId, 'B learned A');
  assert.equal(readPeers(alice)[bob.walletId].publicKey.length > 0, true, 'public key stored, never the private key');
  assert.ok(!JSON.stringify(readPeers(alice)).includes('PRIVATE'), 'peers.json never contains private material');

  // 换公钥 = 拒绝（身份变更必须人工重新互认）
  const other = createWallet(rootA, 'mallory');
  const forged = JSON.parse(JSON.stringify(makePairCard(other)));
  forged.payload.walletId = bob.walletId;          // 冒充 bob 的 id
  forged.from = bob.walletId;
  assert.throws(() => addPeerFromCard(alice, forged), /does not match its public key/, 'a swapped public key is rejected');

  // ===== 1b. D-45：旧版本 / 版本不一致 = 拒绝交易，不是提示 =====
  const oldCard = JSON.parse(JSON.stringify(makePairCard(bob)));
  oldCard.schema = 'logideal/envelope@0';
  delete oldCard.proto;
  delete oldCard.core;
  assert.throws(() => addPeerFromCard(alice, oldCard), /旧版本|不允许交易/, 'old envelope@0 card is refused');
  // D-57：新软件可以读旧卡（接手旧单），但不能读更新版本发来的卡。
  const newerCore = JSON.parse(JSON.stringify(makePairCard(bob)));
  newerCore.core = '9.9.9';
  assert.throws(() => addPeerFromCard(alice, newerCore), /更新的版本|升级/, 'a newer build version is refused');
  const newerProto = JSON.parse(JSON.stringify(makePairCard(bob)));
  newerProto.schema = 'logideal/envelope@9';
  newerProto.proto = 9;
  assert.throws(() => addPeerFromCard(alice, newerProto), /更新的版本/, 'a newer protocol is refused instead of guessed at');
  const paired = readPeers(alice)[bob.walletId];
  assert.equal(paired.proto, 1, 'paired peer records the protocol version');
  assert.ok(paired.core, 'paired peer records the build version');

  // ===== 2. A 挂任务 → 任务卡片 → B 导入 =====
  const dealA = await postQuest(storeA, {
    client: alice.walletId, title: '双机送信', filePath: money,
    faceValue: '10 图片币', terms: '受托方本人提交送达证明', signer: alice,
    previewPath: thumbPath, claim: { name: '送信记录', category: 'document' },
  });
  const cardDeal = makeDealCard(alice, dealA);
  assert.equal(cardDeal.proto, 1, 'deal card carries the protocol version');
  assert.ok(cardDeal.core, 'deal card carries the build version');
  assert.ok(!JSON.stringify(cardDeal).includes('"ref"'), 'deal card never carries the ciphertext name');
  // D-46：识别摘要 + 缩略图字节随卡走；原件仍是密文
  assert.equal(cardDeal.payload.asset.mime, 'text/plain', 'the card names the real container');
  assert.equal(cardDeal.payload.asset.preview.dataB64, thumb.toString('base64'), 'the thumbnail travels inside the card');
  assert.equal(cardDeal.payload.asset.preview.sourceSha256, dealA.asset.sha256, 'the thumbnail is pinned to the original');
  assert.deepEqual(cardDeal.payload.asset.claim, { name: '送信记录', category: 'document' });

  // D-57：新软件自动接手旧单（旧单仍可继续）；更新版本创建的单子才拒绝。
  {
    const oldRoot = mkdtempSync(join(tmpdir(), 'logideal-peer-old-'));
    const oldStore = new DealStore(oldRoot);
    const oldDeal = await postQuest(oldStore, {
      client: alice.walletId, title: '旧单接手', filePath: money,
      faceValue: '1 图片币', terms: '旧单', signer: alice,
    });
    oldDeal.proto = 0;
    oldDeal.appVersion = '0.1.1';
    const acceptedOld = acceptQuest(oldStore, oldDeal.id, bob.walletId, { signer: bob });
    assert.equal(acceptedOld.state, 'accepted', 'an old deal is automatically taken over and can be accepted');
    assert.ok(acceptedOld.migratedTo, 'the old deal records which build took it over');
    const futureDeal = await postQuest(oldStore, {
      client: alice.walletId, title: '未来单', filePath: money,
      faceValue: '1 图片币', terms: '未来单', signer: alice,
    });
    futureDeal.appVersion = '9.9.9';
    assert.throws(() => acceptQuest(oldStore, futureDeal.id, bob.walletId), /更新的版本|升级/, 'a deal from a newer build is refused');
    rmSync(oldRoot, { recursive: true, force: true });
  }

  const importedB = importDealCard(storeB, bob, cardDeal);
  assert.equal(importedB.deal.client, alice.walletId, 'B sees A as the client');
  assert.equal(importedB.deal.state, 'posted', 'imported deal is posted');
  assert.equal(importedB.deal.asset.sha256, dealA.asset.sha256, 'asset hash travels, bytes do not');
  assert.equal(importedB.deal.asset.ref, null, 'B has no ciphertext on its machine');
  assert.equal(importedB.deal.rail, 'file', 'D-40: the deal card tells the hero which rail this deal runs on');
  assert.equal(importedB.deal.asset.preview.dataB64, thumb.toString('base64'), 'B received the thumbnail bytes, verified against the hash');
  assert.equal(importedB.deal.asset.preview.sourceSha256, importedB.deal.asset.sha256, 'B can re-check the original binding');
  assert.equal(importedB.skipped, false, 'first import is not a skip');

  // 重复导入：内容一致 → 幂等跳过；内容不同 → 拒绝，不覆盖
  assert.equal(importDealCard(storeB, bob, cardDeal).skipped, true, 're-importing the same card is idempotent');
  const tamperedDeal = JSON.parse(JSON.stringify(cardDeal));
  tamperedDeal.payload.title = '被改过的标题';
  assert.throws(() => importDealCard(storeB, bob, tamperedDeal), /signature verification/, 'tampering breaks the signature');
  const conflict = JSON.parse(JSON.stringify(makeDealCard(alice, { ...dealA, title: '另一个标题' })));
  assert.throws(() => importDealCard(storeB, bob, conflict), /different content/, 'a conflicting re-publish is refused');

  // D-46：即使卡片签名有效，缩略图字节与摘要对不上也必须整卡拒收（不猜、不修）
  const badPreviewDeal = JSON.parse(JSON.stringify(dealA));
  badPreviewDeal.asset.preview.dataB64 = Buffer.from('not the thumbnail').toString('base64');
  assert.throws(
    () => importDealCard(storeB, bob, makeDealCard(alice, badPreviewDeal)),
    /preview bytes do not match|declared size/,
    'a validly signed card with tampered thumbnail bytes is refused',
  );
  const badSourceDeal = JSON.parse(JSON.stringify(dealA));
  badSourceDeal.asset.preview.sourceSha256 = 'b'.repeat(64);
  assert.throws(
    () => importDealCard(storeB, bob, makeDealCard(alice, badSourceDeal)),
    /not bound to this asset/,
    'a thumbnail pinned to a different original is refused',
  );

  // 未互认的钱包发来的卡片 = 拒（新钱包 carol 没有任何 peers）
  const carol = createWallet(rootA, 'carol');
  const strangerStore = new DealStore(carol.dir);
  assert.throws(() => importDealCard(strangerStore, carol, cardDeal), /not a recognised peer/, 'cards from unknown wallets are refused');

  // ===== 3. B 接单 → 接单卡 → A 导入 =====
  acceptQuest(storeB, dealA.id, bob.walletId, { signer: bob });
  const cardAccept = makeAcceptCard(bob, storeB.get(dealA.id));
  importAcceptCard(storeA, alice, cardAccept);
  const acceptedA = storeA.get(dealA.id);
  assert.equal(acceptedA.hero, bob.walletId, 'A records B as the hero');
  assert.equal(acceptedA.state, 'accepted', 'A deal moved to accepted');
  assert.equal(importAcceptCard(storeA, alice, cardAccept).skipped, true, 're-importing accept is idempotent');

  // 别人代转接单卡 = 拒（信封 from 与 hero 不一致）
  const wrongHero = JSON.parse(JSON.stringify(cardAccept));
  wrongHero.payload.hero = alice.walletId;
  assert.throws(() => importAcceptCard(storeA, alice, wrongHero), /signature verification|must be the sender/, 'hero must be the sender');

  // ===== 4. B 交证明 → 证明卡 → A 导入；导入证明不得结算 =====
  const evidenceText = 'fulfilled: 信已送到集市，收件人签收';
  submitEvidence(storeB, dealA.id, bob.walletId, evidenceText);
  const cardEv = makeEvidenceCard(bob, storeB.get(dealA.id), evidenceText);
  importEvidenceCard(storeA, alice, cardEv);
  assert.equal(storeA.get(dealA.id).evidence.length, 1, 'A received the evidence');
  assert.equal(storeA.get(dealA.id).state, 'accepted', 'importing evidence never settles the deal');
  assert.equal(importEvidenceCard(storeA, alice, cardEv).skipped, true, 'duplicate evidence is idempotent');

  // ===== 5. A 裁决 → 裁决卡 → B 导入 → B 回执 → A 导入 → 两边同一个 recordHash =====
  await settleQuest(storeA, dealA.id, 'mock', { signers: {} });
  const settledA0 = storeA.get(dealA.id);
  assert.equal(settledA0.state, 'settled', 'A settled');
  const cardVerdict = makeVerdictCard(alice, settledA0);
  storeA.persist();

  const verdictB = importVerdictCard(storeB, bob, cardVerdict);
  assert.equal(verdictB.needsConfirm, true, 'B knows it must confirm');
  const settledB = storeB.get(dealA.id);
  assert.equal(settledB.state, 'settled', 'B marked settled');
  assert.equal(settledB.record.real, false, 'B record is not verified until both signatures exist');
  // D-40 / L3：放行回执必须随裁决卡到达收款方（轨道只在持有资产的那台机器上执行一次）
  assert.equal(settledB.release?.rail, 'file', 'B receives the rail that actually released the money');
  assert.equal(settledB.release?.receipt?.kind, 'file-custody', 'B receives the release receipt itself');
  assert.equal(settledB.release?.receipt?.claimableBy, bob.walletId, 'the receipt names B as the payee');
  assert.equal(settledB.release?.receipt?.v, 1, 'D-51: receipt carries the common version');
  assert.equal(settledB.release?.receipt?.phase, 'release', 'D-51: receipt says which phase it proves');
  assert.equal(settledB.release?.receipt?.dealId, dealA.id, 'D-51: receipt is bound to this deal');
  assert.equal(settledB.release?.receipt?.bodySha256, cardVerdict.payload.bodySha256, 'D-51: receipt is bound to the record body');

  // 没有回执的裁决卡 = 拒（旧核心签的卡不许悄悄过关）
  const noReceipt = JSON.parse(JSON.stringify(cardVerdict));
  delete noReceipt.payload.release;
  noReceipt.sig = signCanonical(alice, noReceipt.payload); // 签名合法，就是缺回执
  assert.throws(() => importVerdictCard(storeB, bob, noReceipt), /no rail release receipt/, 'a release verdict without its receipt is refused');

  // 回执写的轨道与本单不符 = 拒
  const wrongRail = JSON.parse(JSON.stringify(cardVerdict));
  wrongRail.payload.release = { ...wrongRail.payload.release, rail: 'manual' };
  wrongRail.sig = signCanonical(alice, wrongRail.payload);
  assert.throws(() => importVerdictCard(storeB, bob, wrongRail), /runs on file/, 'a receipt from another rail is refused');

  // 回执写的收款人不是本单受托方 = 拒
  const wrongPayee = JSON.parse(JSON.stringify(cardVerdict));
  wrongPayee.payload.release = { ...wrongPayee.payload.release, receipt: { ...wrongPayee.payload.release.receipt, claimableBy: alice.walletId } };
  wrongPayee.sig = signCanonical(alice, wrongPayee.payload);
  assert.throws(() => importVerdictCard(storeB, bob, wrongPayee), /different payee/, 'a receipt for someone else is refused');

  // D-51：回执金额与记录不符 / 未绑定记录正文 = 拒（即使卡片签名合法）
  const wrongAmount = JSON.parse(JSON.stringify(cardVerdict));
  wrongAmount.payload.release = { ...wrongAmount.payload.release, receipt: { ...wrongAmount.payload.release.receipt, amount: '2' } };
  wrongAmount.sig = signCanonical(alice, wrongAmount.payload);
  assert.throws(() => importVerdictCard(storeB, bob, wrongAmount), /receipt amount 2 does not match expected 1/, 'a receipt claiming another amount is refused');

  const unbound = JSON.parse(JSON.stringify(cardVerdict));
  unbound.payload.release = { ...unbound.payload.release, receipt: { ...unbound.payload.release.receipt, bodySha256: undefined } };
  unbound.sig = signCanonical(alice, unbound.payload);
  assert.throws(() => importVerdictCard(storeB, bob, unbound), /not bound to this record body/, 'a receipt without the record-body binding is refused');

  const cardConfirm = makeConfirmCard(bob, settledB);
  const confirmedA = importConfirmCard(storeA, alice, cardConfirm);
  assert.equal(confirmedA.real, true, 'A record is verified after the hero confirmation');

  const finalA = storeA.get(dealA.id);
  const finalB = storeB.get(dealA.id);
  assert.equal(finalA.recordHash, finalB.recordHash, 'both machines agree on recordHash');
  assert.equal(finalA.record.real, true, 'A: real = true');
  assert.equal(finalB.record.real, true, 'B: real = true');
  assert.equal(finalA.record.asset.preview.dataB64, undefined, 'D-46: the record keeps the thumbnail hash, not its bytes');
  assert.match(finalA.record.asset.preview.sha256, /^[0-9a-f]{64}$/, 'D-46: the record still pins the thumbnail it saw');
  assert.ok(finalA.record.settleConfirmedSig.client, 'client confirmation present');
  assert.ok(finalA.record.settleConfirmedSig.hero, 'hero confirmation present');

  // 回执被篡改 = 拒
  const badConfirm = JSON.parse(JSON.stringify(cardConfirm));
  badConfirm.payload.bodySha256 = 'f'.repeat(64);
  assert.throws(() => importConfirmCard(storeA, alice, badConfirm), /signature verification/, 'tampered confirm card is rejected');

  // ===== 6. 边界：未知单号的卡片、非当事方导出 =====
  const ghost = JSON.parse(JSON.stringify(cardEv));
  ghost.payload.dealId = 'deal_ghost_0_00000000';
  ghost.sig = signCanonical(bob, ghost.payload); // 签名合法，但本机没有这单
  assert.throws(() => importEvidenceCard(storeA, alice, ghost), /deal not found/, 'cards for unknown deals are refused');

  // ===== 7. 重放防线（D-41）：放弃之后旧接单卡作废；结算之后不再收证据 =====
  const deal2 = await postQuest(storeA, {
    client: alice.walletId, title: '重放测试', filePath: money,
    faceValue: '3 图片币', terms: '送达即完成', signer: alice,
  });
  importDealCard(storeB, bob, makeDealCard(alice, deal2));
  acceptQuest(storeB, deal2.id, bob.walletId, { signer: bob });
  const staleAccept = makeAcceptCard(bob, storeB.get(deal2.id));
  importAcceptCard(storeA, alice, staleAccept);
  assert.equal(storeA.get(deal2.id).state, 'accepted', '第一次接单正常');

  // bob 放弃（在 B 机发起，A 机作为副本同步拿到重开时刻）
  relinquishQuest(storeB, deal2.id, bob.walletId, { signer: bob, mirrors: [storeA] });
  assert.equal(storeA.get(deal2.id).state, 'posted', 'A 机也回到 posted');
  assert.ok(storeA.get(deal2.id).reopenedAt, 'A 机记下重开时刻');
  assert.throws(() => importAcceptCard(storeA, alice, staleAccept), /before the deal was reopened/, '重放旧接单卡 → 拒（人不会被绑回去）');

  // 诚实路径：bob 真的要重新接单，会签一张时间更晚的新卡 → 正常通过
  await new Promise((r) => setTimeout(r, 5));
  acceptQuest(storeB, deal2.id, bob.walletId, { signer: bob });
  const freshAccept = makeAcceptCard(bob, storeB.get(deal2.id));
  assert.equal(importAcceptCard(storeA, alice, freshAccept).skipped, false, '新接单卡（重开之后签发）→ 通过');

  // 结算之后：旧证据卡不得再塞进来
  const evText2 = 'fulfilled: 第二次送达';
  submitEvidence(storeB, deal2.id, bob.walletId, evText2);
  const evCard2 = makeEvidenceCard(bob, storeB.get(deal2.id), evText2);
  importEvidenceCard(storeA, alice, evCard2);
  assert.equal(storeA.get(deal2.id).evidence.length >= 1, true, '举证阶段照常收');
  await settleQuest(storeA, deal2.id, 'mock');
  assert.equal(storeA.get(deal2.id).state, 'settled', '第二单结算');
  assert.throws(() => importEvidenceCard(storeA, alice, evCard2), /evidence is closed/, '结算后重放证据卡 → 拒');

  // 退款也要带回执（裁决卡的另一条分支）
  const deal3 = await postQuest(storeA, {
    client: alice.walletId, title: '退款回执', filePath: money,
    faceValue: '1 图片币', terms: '送达即完成', signer: alice,
  });
  importDealCard(storeB, bob, makeDealCard(alice, deal3));
  await refundQuest(storeA, deal3.id, { caller: alice.walletId });
  const refundCard = makeVerdictCard(alice, storeA.get(deal3.id));
  assert.equal(refundCard.payload.refund?.rail, 'file', '退款卡也带轨道回执');
  assert.equal(refundCard.payload.refund?.receipt?.v, 1, 'D-51: refund receipt has the common version');
  assert.equal(refundCard.payload.refund?.receipt?.phase, 'refund', 'D-51: refund receipt says refund');
  assert.equal(refundCard.payload.refund?.receipt?.amount, '1', 'D-51: refund receipt carries the full refund amount');
  const badRefund = JSON.parse(JSON.stringify(refundCard));
  badRefund.payload.refund = { ...badRefund.payload.refund, receipt: { ...badRefund.payload.refund.receipt, amount: '0' } };
  badRefund.sig = signCanonical(alice, badRefund.payload);
  assert.throws(() => importVerdictCard(storeB, bob, badRefund), /refund receipt is not valid/, 'a refund receipt for the wrong amount is refused');
  importVerdictCard(storeB, bob, refundCard);
  const refundedB = storeB.get(deal3.id);
  assert.equal(refundedB.state, 'failed', 'B 收到退款裁决');
  assert.equal(refundedB.refund?.receipt?.kind, 'file-refund', 'B 拿到退款回执');

  // ===== 8. revocation-card：跨机撤销一致 / 篡改 / 重放 / 第三方拒收 / 版本门禁 =====
  assert.ok(CARD_TYPES.includes('revocation-card'), 'CARD_TYPES lists revocation-card');
  const dealR = await postQuest(storeA, {
    client: alice.walletId, title: '跨机撤销', filePath: money,
    faceValue: '2 图片币', terms: '送达即完成', signer: alice,
  });
  importDealCard(storeB, bob, makeDealCard(alice, dealR));
  acceptQuest(storeB, dealR.id, bob.walletId, { signer: bob });
  importAcceptCard(storeA, alice, makeAcceptCard(bob, storeB.get(dealR.id)));

  // Tymofii 原始场景：owner（client）在 accept 与 complete 之间撤销 hero 侧 agent
  const revokedA = revokeAgentAuthority(storeA, dealR.id, alice.walletId, {
    agent: bob.walletId,
    principal: 'hero',
    reason: 'owner revoked hero agent',
    signer: alice,
    signerWalletId: alice.walletId,
  });
  const entry = revokedA.authorityRevocations[0];
  const revCard = makeRevocationCard(alice, revokedA, { revocation: entry });
  assert.equal(revCard.type, 'revocation-card');
  assert.equal(revCard.payload.dealId, dealR.id);
  assert.equal(revCard.payload.proto, revokedA.proto);
  assert.equal(revCard.payload.core, revokedA.appVersion);
  assert.equal(revCard.payload.by, alice.walletId);
  assert.equal(revCard.payload.agent, bob.walletId);
  assert.equal(revCard.payload.principal, 'hero');
  assert.equal(revCard.payload.sig, entry.sig, 'entry signature carried verbatim');

  const importedR = importRevocationCard(storeB, bob, revCard);
  assert.equal(importedR.skipped, false);
  assert.equal(importedR.deal.state, 'accepted', 'importing a revocation card never settles the deal');
  const revB = storeB.get(dealR.id);
  assert.equal(revB.authorityRevocations.length, 1);
  assert.equal(revB.authorityRevocations[0].sig, entry.sig);
  assert.equal(activeAuthorityRevocations(storeA.get(dealR.id)).length, 1);
  assert.equal(activeAuthorityRevocations(revB).length, 1);
  assert.deepEqual(activeAuthorityRevocations(storeA.get(dealR.id)), activeAuthorityRevocations(revB), 'two machines agree on active revocations (no divergence)');
  // B 侧五处门禁立即生效
  assert.throws(() => deliverQuest(storeB, dealR.id, bob.walletId), /authority .* revoked/, 'B deliver gate');
  assert.throws(() => submitEvidence(storeB, dealR.id, bob.walletId, 'late'), /authority .* revoked/, 'B evidence gate');
  // 幂等：重复导入同一张卡
  assert.equal(importRevocationCard(storeB, bob, revCard).skipped, true, 're-import is idempotent');
  assert.equal(storeB.get(dealR.id).authorityRevocations.length, 1);
  assert.equal(importCard(storeB, bob, revCard).type, 'revocation-card', 'generic importCard dispatches revocation-card');
  assert.equal(importCard(storeB, bob, revCard).skipped, true);

  // 篡改载荷（信封签名失效）→ 拒
  const tampered = JSON.parse(JSON.stringify(revCard));
  tampered.payload.agent = 'someone-else';
  assert.throws(() => importRevocationCard(storeB, bob, tampered), /signature verification/, 'tampered envelope rejected');

  // 信封签名合法但条目签名伪造（fail-closed）→ 拒
  const forgedEntry = JSON.parse(JSON.stringify(revCard));
  forgedEntry.payload.reason = 'tampered reason';
  forgedEntry.payload.sig = walletSign(bob, authorityRevocationPayload(dealR.id, forgedEntry.payload));
  forgedEntry.sig = signCanonical(alice, forgedEntry.payload);
  assert.throws(() => importRevocationCard(storeB, bob, forgedEntry), /signature verification failed/, 'forged entry signature rejected');

  // 第三方 / 冒名：发件人不是 by（即使信封签名合法）→ 拒；未互认钱包 → 拒
  const wrongAuthor = JSON.parse(JSON.stringify(revCard));
  wrongAuthor.payload.by = bob.walletId;
  wrongAuthor.sig = signCanonical(alice, wrongAuthor.payload);
  assert.throws(() => importRevocationCard(storeB, bob, wrongAuthor), /author must be the sender/, 'sender must equal by');
  const strangerCard = JSON.parse(JSON.stringify(revCard));
  strangerCard.from = carol.walletId;
  strangerCard.sig = signCanonical(carol, strangerCard.payload);
  assert.throws(() => importRevocationCard(storeB, bob, strangerCard), /not a recognised peer/, 'unpaired third party refused');
  assert.throws(() => importRevocationCard(strangerStore, carol, revCard), /not a recognised peer/, 'unpaired wallet cannot import');

  // 权限矩阵越权造卡 → 拒
  assert.throws(
    () => makeRevocationCard(bob, storeB.get(dealR.id), { agent: 'client-agent-1', principal: 'client' }),
    /only the client wallet/,
    'hero cannot issue a client-side revocation card',
  );

  // 版本门禁：envelope@0 明确提示升级到同一版本
  const oldRev = JSON.parse(JSON.stringify(revCard));
  oldRev.schema = 'logideal/envelope@0';
  delete oldRev.proto;
  delete oldRev.core;
  assert.throws(() => importRevocationCard(storeB, bob, oldRev), /升级到同一版本/, 'envelope@0 asks to upgrade to the same version');
  const futureRev = JSON.parse(JSON.stringify(revCard));
  futureRev.core = '9.9.9';
  futureRev.sig = signCanonical(alice, futureRev.payload);
  assert.throws(() => importRevocationCard(storeB, bob, futureRev), /更新的版本|升级/, 'newer build refused');

  // 撤销后的结算闸门：A 机 release 强制降 refund，两机结果一致
  const settledR = await settleQuest(storeA, dealR.id, 'manual', {
    outcome: 'release', party: alice.walletId, reason: 'try release',
  });
  assert.equal(settledR.verdict.outcome, 'refund', 'owner-side revocation downgrades release on A');
  importVerdictCard(storeB, bob, makeVerdictCard(alice, settledR));
  assert.equal(storeB.get(dealR.id).state, 'failed');
  assert.equal(bodyHash(storeA.get(dealR.id)), bodyHash(storeB.get(dealR.id)), 'both machines agree after refund');

  console.log('✅ peer (dual-machine) passed (pair/key-swap/version-mismatch-refused/deal-card+rail/accept-card/evidence/verdict+receipt/verdict-missing-receipt-refused/confirm/same-recordHash/tamper/conflict/unknown-peer/unknown-deal/stale-accept-replay/evidence-after-settle/refund-with-receipt/revocation-card-cross-machine)');
  assert.ok(bodyHash(finalA) === bodyHash(finalB), 'body hash agrees too');
} finally {
  rmSync(rootA, { recursive: true, force: true });
  rmSync(rootB, { recursive: true, force: true });
}
