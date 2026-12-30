// Next-version product iteration tests.
//
// Covers: honest local-cracking risk + future topology boundaries;
// failure-only burn + failure prompt + client-authorized one-click reissue;
// optional multi-executor plugins (race/client-select/fallback) with
// switch/disable/remove/load; optional split-deliverable plugins
// (threshold-shares/plaintext-chunks/full-copy-capsules) with no raw share
// leakage; old-contract automatic migration preserving signatures/recordHash
// while allowing new plugins; and REST meta/plugin/split surfaces.
import { strict as assert } from 'node:assert';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import {
  DealStore, createWallet, postQuest, acceptQuest, submitEvidence, settleQuest,
  deliverQuest, selectExecutorQuest, rejectExecutorQuest, applyDealExecutorPlugin,
  applyDealDeliverablePlugin, reissueFailedQuest, failurePrompt, dealSnapshot,
  makeDealCard, makeDealReceipt, verifyDealReceipt, publicKeyB64, escrow,
  splitKeyShares, combineKeyShares, keyCommit, generateX25519Pair,
  localCrackingRisk, LOCAL_CRACKING_RISK, futureTopologyBoundaries, FUTURE_TOPOLOGY_BOUNDARIES,
  listExecutorPlugins, getExecutorPlugin, hasExecutorPlugin, removeExecutorPlugin,
  disableExecutorPlugin, enableExecutorPlugin, setActiveExecutorPlugin,
  activeExecutorPluginName, loadExecutorPlugin, installBuiltinExecutorPlugins,
  listDeliverablePlugins, getDeliverablePlugin, hasDeliverablePlugin,
  removeDeliverablePlugin, disableDeliverablePlugin, enableDeliverablePlugin,
  setActiveDeliverablePlugin, activeDeliverablePluginName, loadDeliverablePlugin,
  installBuiltinDeliverablePlugins, startApi,
} from '../src/index.js';
import { sign as walletSign, verify } from '../src/wallet.js';
import { VERSION } from '../src/version.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-next-'));
const HOUR = 3600 * 1000;
const iso = (ms) => new Date(ms).toISOString();
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function deadlines(overrides = {}) {
  const now = Date.now();
  return normalizeDeadlines({
    acceptBy: iso(now + 24 * HOUR),
    deliverBy: iso(now + 72 * HOUR),
    reviewSec: 48 * 3600,
    objectionSec: 24 * 3600,
    deliveryGraceSec: 24 * 3600,
    autoConfirm: true,
    ...overrides,
  }, new Date(now));
}

// imported separately to keep the big index import list readable
import { normalizeDeadlines } from '../src/index.js';

function mkWallet(name, content) {
  const wallet = createWallet(root, `${name}-${Math.random().toString(16).slice(2, 8)}`);
  const store = new DealStore(wallet.dir);
  const money = join(root, `${name}-${Math.random().toString(16).slice(2, 8)}.bin`);
  writeFileSync(money, Buffer.isBuffer(content) ? content : Buffer.from(content ?? `money-${name}`));
  return { wallet, store, money };
}

async function postBasic(client, extra = {}) {
  return postQuest(client.store, {
    client: client.wallet.walletId,
    title: extra.title ?? 'next-version deal',
    filePath: extra.filePath ?? client.money,
    faceValue: extra.faceValue ?? '1 图片币',
    terms: extra.terms ?? 'deliver',
    signer: client.wallet,
    ...extra,
  });
}

function prepareMulti(plugin, tag) {
  const client = mkWallet(`client-${tag}`);
  const heroA = mkWallet(`heroA-${tag}`);
  const heroB = mkWallet(`heroB-${tag}`);
  return { client, heroA, heroB };
}

async function postMulti(w, plugin, tag) {
  const d = await postQuest(w.client.store, {
    client: w.client.wallet.walletId,
    title: `multi ${tag}`,
    filePath: w.client.money,
    faceValue: '1 图片币',
    terms: 'first valid delivery wins',
    signer: w.client.wallet,
    deadlines: deadlines(),
    executorPlugin: plugin,
    executorCandidates: [w.heroA.wallet.walletId, w.heroB.wallet.walletId],
  });
  acceptQuest(w.client.store, d.id, w.heroA.wallet.walletId, {
    signer: w.heroA.wallet, mirrors: [w.heroA.store],
  });
  acceptQuest(w.client.store, d.id, w.heroB.wallet.walletId, {
    signer: w.heroB.wallet, mirrors: [w.heroB.store],
  });
  return d;
}

try {
  // ===== 1. Honest local-cracking risk + future topology boundaries =====
  {
    const r = localCrackingRisk();
    assert.equal(r.schema, 'logideal-local-cracking-risk@1');
    assert.equal(r.perDealRandomKeyBytes, 32);
    assert.equal(r.noBruteForcePromise, true);
    assert.equal(r.lowEntropyPlaintextEnumeration.applies, true);
    assert.ok(/sha256/i.test(r.lowEntropyPlaintextEnumeration.note));
    assert.equal(r.previewByteLeakage.applies, true);
    assert.equal(r.localWalletReaderRisk.applies, true);
    assert.equal(r.extraRounds, 0);
    assert.equal(r.extraKdfRounds, 0);
    assert.deepEqual(localCrackingRisk(), r, 'risk declaration returns fresh copy');
    assert.ok(Object.isFrozen(LOCAL_CRACKING_RISK), 'constant declaration is frozen');

    const boundaries = futureTopologyBoundaries();
    assert.deepEqual(boundaries.map((x) => x.id), ['one-to-many', 'many-to-one', 'many-to-many']);
    assert.ok(boundaries.every((x) => x.status === 'future-boundary'));
    assert.deepEqual(boundaries, futureTopologyBoundaries());
    assert.ok(Object.isFrozen(FUTURE_TOPOLOGY_BOUNDARIES), 'boundaries constant is frozen');
  }

  // ===== 2. Failure-only burn + failure prompt + client-authorized one-click reissue =====
  {
    const client = mkWallet('fail-client', 'reissue original plaintext bytes');
    const hero = mkWallet('fail-hero');
    const originalBytes = readFileSync(client.money);
    const d = await postBasic(client);
    acceptQuest(client.store, d.id, hero.wallet.walletId, { signer: hero.wallet, mirrors: [hero.store] });
    submitEvidence(client.store, d.id, hero.wallet.walletId, 'work unfinished', { mirrors: [hero.store] });
    const failed = await settleQuest(client.store, d.id, 'mock', {
      signers: { client: client.wallet, hero: hero.wallet }, mirrors: [hero.store],
    });
    assert.equal(failed.state, 'failed');
    assert.equal(failed.evidence.length, 1, 'failure preserves evidence');
    assert.equal(failed.record?.outcome, 'refund', 'wire outcome refund = transaction failure');
    assert.ok(failed.recordHash, 'failure locks a dual-signed recordHash');
    assert.equal(failed.record.clientSig, failed.clientSig);
    assert.equal(failed.record.heroSig, failed.heroSig);
    assert.equal(typeof failed.record.settleConfirmedSig.client, 'string');
    assert.equal(typeof failed.record.settleConfirmedSig.hero, 'string');
    assert.equal(failed.record.real, true, 'failure record carries both confirmation signatures');
    const failureHash = failed.recordHash;
    const failureRecordJson = JSON.stringify(failed.record);
    assert.equal(hero.store.get(d.id).recordHash, failureHash, 'failure record mirrors to hero');
    assert.equal(hero.store.get(d.id).evidence.length, 1, 'hero evidence preserved too');
    assert.equal(escrow.verify(client.wallet.dir, failed.asset).found, false, 'failure auto-burns ciphertext');
    assert.ok((failed.log || []).some((e) => e.event === 'ciphertext burned (failed transaction)'));
    assert.equal(failed.failure?.schema, 'logideal-failure-notice@1');
    assert.equal(failed.failurePrompt, undefined, 'prompt is derived, not persisted on deal');
    const prompt = failurePrompt(failed);
    assert.equal(prompt.schema, 'logideal-failure-prompt@1');
    assert.equal(prompt.transactionSucceeded, false);
    assert.equal(prompt.ciphertextBurned, true);
    assert.equal(prompt.keyBurned, true);
    assert.equal(prompt.evidencePreserved, true);
    assert.equal(prompt.recordPreserved, true);
    assert.equal(prompt.recordHash, failed.recordHash);
    assert.equal(prompt.reissueRequired, true);
    assert.equal(prompt.action.id, 'reissue-ciphertext');
    assert.equal(prompt.action.requiresClientAuthorization, true);
    assert.equal(prompt.action.endpoint, `/deals/${d.id}/reissue`);

    // Only the client wallet can authorize reissue, and plaintext must match the signed hash.
    await assert.rejects(
      () => reissueFailedQuest(client.store, d.id, {
        caller: hero.wallet.walletId, signer: hero.wallet, filePath: client.money,
      }),
      /only the client/i,
      'non-client cannot reissue',
    );
    await assert.rejects(
      () => reissueFailedQuest(client.store, d.id, {
        caller: client.wallet.walletId, signer: client.wallet,
        contentBuffer: Buffer.from('different plaintext'), filename: 'different.bin',
      }),
      /does not match.*sha256/i,
      'reissued plaintext must match original signed sha256',
    );
    // One-click client reissue re-encrypts the original plaintext and archives the failure.
    const reissued = await reissueFailedQuest(client.store, d.id, {
      caller: client.wallet.walletId, signer: client.wallet,
      filePath: client.money, mirrors: [hero.store],
    });
    assert.equal(reissued.state, 'posted');
    assert.equal(reissued.hero, null);
    assert.equal(reissued.reissueCount, 1);
    assert.equal(reissued.previousFailures.length, 1);
    assert.equal(reissued.previousFailures[0].recordHash, failureHash);
    assert.equal(JSON.stringify(reissued.previousFailures[0].record), failureRecordJson,
      'archived failure record bytes unchanged');
    assert.equal(reissued.previousFailures[0].record.outcome, 'refund');
    assert.equal(reissued.previousFailures[0].evidence.length, 1);
    assert.equal(reissued.failurePromptResolved.previousRecordHash, failureHash);
    assert.equal(failurePrompt(reissued), null, 'reissued deal is no longer in failure prompt state');
    assert.equal(escrow.verify(client.wallet.dir, reissued.asset).found, true, 'fresh ciphertext created');
    assert.equal(verify(root, client.wallet.walletId, dealSnapshot(reissued), reissued.clientSig), true,
      'reissued clientSig verifies on fresh snapshot');
    assert.equal(hero.store.get(d.id).state, 'posted', 'reissue mirrors to hero copy');

    // The reissued contract can be retried to success; success never burns ciphertext/K.
    acceptQuest(client.store, d.id, hero.wallet.walletId, { signer: hero.wallet, mirrors: [hero.store] });
    submitEvidence(client.store, d.id, hero.wallet.walletId, 'fulfilled now', { mirrors: [hero.store] });
    const settled = await settleQuest(client.store, d.id, 'mock', {
      signers: { client: client.wallet, hero: hero.wallet }, mirrors: [hero.store],
    });
    assert.equal(settled.state, 'settled');
    assert.equal(settled.record.outcome, 'release');
    assert.equal(settled.record.real, true);
    assert.equal(escrow.verify(client.wallet.dir, settled.asset).found, true, 'success keeps ciphertext');
    const dec1 = escrow.decryptToBuffer(client.wallet.dir, settled.asset);
    const dec2 = escrow.decryptToBuffer(client.wallet.dir, settled.asset);
    assert.deepEqual(dec1, originalBytes);
    assert.deepEqual(dec2, originalBytes, 'success never auto-burns ciphertext/key');
    await assert.rejects(
      () => reissueFailedQuest(client.store, d.id, {
        caller: client.wallet.walletId, signer: client.wallet, filePath: client.money,
      }),
      /only a failed transaction/i,
      'successful transaction cannot be reissued as failure',
    );
  }

  // ===== 3. Plugin registries: switchable / removable / disable / loader + Shamir =====
  {
    const exNames = listExecutorPlugins().map((p) => p.name);
    for (const n of ['race', 'client-select', 'fallback']) assert.ok(exNames.includes(n), `executor ${n} builtin`);
    assert.equal(getExecutorPlugin('first-wins').name, 'race', 'executor alias resolves');
    assert.equal(getExecutorPlugin('substitute').name, 'fallback', 'executor alias resolves');

    disableExecutorPlugin('fallback');
    assert.equal(hasExecutorPlugin('fallback'), false);
    assert.throws(() => getExecutorPlugin('fallback'), /disabled/);
    enableExecutorPlugin('fallback');
    assert.equal(hasExecutorPlugin('fallback'), true);
    setActiveExecutorPlugin('race');
    assert.equal(activeExecutorPluginName(), 'race');
    setActiveExecutorPlugin(null);
    assert.equal(activeExecutorPluginName(), null);
    assert.equal(removeExecutorPlugin('fallback'), true);
    assert.equal(hasExecutorPlugin('fallback'), false);
    installBuiltinExecutorPlugins();
    assert.equal(hasExecutorPlugin('fallback'), true, 'builtins can be reinstalled after removal');

    const customExecPath = join(root, 'custom-executor.mjs');
    writeFileSync(customExecPath, [
      'export default {',
      '  name: "custom-exec",',
      '  label: "custom executor",',
      '  capabilities: () => ({ multiExecutor: true, mode: "custom-exec" }),',
      '  onDeliver({ hero }) { return { winner: hero }; },',
      '  select({ hero }) { return hero; },',
      '  onReject() { return null; },',
      '};',
      '',
    ].join('\n'));
    assert.equal(await loadExecutorPlugin(customExecPath), 'custom-exec');
    assert.equal(hasExecutorPlugin('custom-exec'), true);
    assert.equal(removeExecutorPlugin('custom-exec'), true);
    assert.equal(hasExecutorPlugin('custom-exec'), false);

    const delNames = listDeliverablePlugins().map((p) => p.name);
    for (const n of ['threshold-shares', 'plaintext-chunks', 'full-copy-capsules']) {
      assert.ok(delNames.includes(n), `deliverable ${n} builtin`);
    }
    assert.equal(getDeliverablePlugin('threshold').name, 'threshold-shares');
    disableDeliverablePlugin('plaintext-chunks');
    assert.equal(hasDeliverablePlugin('plaintext-chunks'), false);
    assert.throws(() => getDeliverablePlugin('plaintext-chunks'), /disabled/);
    enableDeliverablePlugin('plaintext-chunks');
    setActiveDeliverablePlugin('full-copy-capsules');
    assert.equal(activeDeliverablePluginName(), 'full-copy-capsules');
    setActiveDeliverablePlugin(null);
    assert.equal(activeDeliverablePluginName(), null);
    assert.equal(removeDeliverablePlugin('plaintext-chunks'), true);
    installBuiltinDeliverablePlugins();
    assert.equal(hasDeliverablePlugin('plaintext-chunks'), true);

    // GF(256) Shamir threshold shares reconstruct from any k shares, fail below k.
    const rawKey = Buffer.from('00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f', 'hex');
    const shares = splitKeyShares(rawKey, { n: 5, k: 3 });
    assert.equal(shares.length, 5);
    for (const subset of [[0, 1, 2], [0, 2, 4], [1, 3, 4]]) {
      const rec = combineKeyShares(subset.map((i) => shares[i]), { k: 3 });
      assert.deepEqual(rec, rawKey, `subset ${subset.join(',')} reconstructs key`);
    }
    assert.throws(() => combineKeyShares(shares.slice(0, 2), { k: 3 }), /not enough shares/);
    assert.throws(() => combineKeyShares([shares[0], shares[0], shares[1]], { k: 3 }), /duplicate share index/);
    const customDelPath = join(root, 'custom-deliverable.mjs');
    writeFileSync(customDelPath, [
      'export default {',
      '  name: "custom-split",',
      '  capabilities: () => ({ split: true, mode: "custom-split" }),',
      '  async prepare() { return { mode: "custom-split" }; },',
      '};',
      '',
    ].join('\n'));
    assert.equal(await loadDeliverablePlugin(customDelPath), 'custom-split');
    assert.equal(hasDeliverablePlugin('custom-split'), true);
    removeDeliverablePlugin('custom-split');
    assert.equal(hasDeliverablePlugin('custom-split'), false);
  }

  // ===== 4. Multi-executor plugins =====
  {
    // 4a. race: first valid delivery wins; same marker retry is idempotent.
    const w = prepareMulti('race', 'race');
    const d = await postMulti(w, 'race', 'race');
    assert.ok(d.executorCandidates.every((c) => c.status === 'accepted'), 'both candidates accepted');
    assert.throws(
      () => acceptQuest(w.client.store, d.id, w.heroA.wallet.walletId, { signer: w.heroA.wallet }),
      /already accepted/,
      'same candidate cannot accept twice',
    );
    const deliveredA = deliverQuest(w.client.store, d.id, w.heroA.wallet.walletId, {
      mirrors: [w.heroA.store, w.heroB.store], note: 'first delivery', marker: 'race-m1',
    });
    assert.equal(deliveredA.state, 'accepted');
    assert.equal(deliveredA.executorWinner, w.heroA.wallet.walletId);
    assert.equal(deliveredA.hero, w.heroA.wallet.walletId);
    assert.equal(deliveredA.delivery.by, w.heroA.wallet.walletId);
    assert.equal(deliveredA.delivery.marker, 'race-m1');
    const deliveredAt = deliveredA.delivery.at;
    const evidenceCount = deliveredA.evidence.length;
    const logCount = deliveredA.log.length;
    const retryA = deliverQuest(w.client.store, d.id, w.heroA.wallet.walletId, {
      mirrors: [w.heroA.store], note: 'first delivery', marker: 'race-m1',
    });
    assert.equal(retryA.delivery.at, deliveredAt, 'retry same marker is a no-op');
    assert.equal(retryA.evidence.length, evidenceCount);
    assert.equal(retryA.log.length, logCount);
    assert.throws(
      () => deliverQuest(w.client.store, d.id, w.heroB.wallet.walletId, {
        mirrors: [w.heroB.store], note: 'late', marker: 'race-m2',
      }),
      /already delivered/i,
      'second valid delivery after winner is rejected',
    );
    assert.equal(w.client.store.get(d.id).hero, w.heroA.wallet.walletId);
    const settledRace = await settleQuest(w.client.store, d.id, 'manual', {
      outcome: 'release', party: w.client.wallet.walletId, reason: 'race winner',
      signers: { client: w.client.wallet, hero: w.heroA.wallet },
      mirrors: [w.heroA.store, w.heroB.store],
    });
    assert.equal(settledRace.state, 'settled');
    assert.ok(settledRace.recordHash);
    assert.deepEqual(settledRace.record.parties, [w.client.wallet.walletId, w.heroA.wallet.walletId]);
    assert.equal(w.heroA.store.get(d.id).recordHash, settledRace.recordHash);
    const retriedSettle = await settleQuest(w.client.store, d.id, 'mock', {
      signers: {}, mirrors: [w.heroA.store],
    });
    assert.equal(retriedSettle.recordHash, settledRace.recordHash, 'settled multi deal idempotent');
    const retriedDeliver = deliverQuest(w.client.store, d.id, w.heroA.wallet.walletId, {
      mirrors: [w.heroA.store], marker: 'race-m1',
    });
    assert.equal(retriedDeliver.recordHash, settledRace.recordHash, 'post-settle marker retry leaves recordHash');
    const successBytes = escrow.decryptToBuffer(w.client.wallet.dir, settledRace.asset);
    assert.deepEqual(escrow.decryptToBuffer(w.client.wallet.dir, settledRace.asset), successBytes,
      'success on multi-executor deal never auto-burns');

    // 4b. client-select: simultaneous deliveries stay pending until client selects.
    {
      const m = prepareMulti('client-select', 'select');
      const deal = await postMulti(m, 'client-select', 'select');
      deliverQuest(m.client.store, deal.id, m.heroA.wallet.walletId, {
        mirrors: [m.heroA.store], note: 'A delivered', marker: 'sel-a',
      });
      let cur = m.client.store.get(deal.id);
      assert.equal(cur.executorWinner ?? null, null, 'pending until client selects');
      assert.equal(cur.delivery ?? null, null, 'pending delivery not selected');
      deliverQuest(m.client.store, deal.id, m.heroB.wallet.walletId, {
        mirrors: [m.heroB.store], note: 'B delivered', marker: 'sel-b',
      });
      cur = m.client.store.get(deal.id);
      assert.equal(cur.evidence.length, 2, 'both delivery candidates recorded');
      assert.ok(cur.evidence.every((e) => e.kind === 'delivery-candidate'));
      assert.throws(
        () => selectExecutorQuest(m.client.store, deal.id, m.heroA.wallet.walletId, m.heroA.wallet.walletId),
        /only the client/i,
        'non-client cannot select executor',
      );
      assert.throws(
        () => selectExecutorQuest(m.client.store, deal.id, m.client.wallet.walletId, 'nobody'),
        /not an eligible executor|has not delivered/i,
      );
      const selected = selectExecutorQuest(m.client.store, deal.id, m.client.wallet.walletId, m.heroB.wallet.walletId, {
        mirrors: [m.heroA.store, m.heroB.store],
      });
      assert.equal(selected.executorWinner, m.heroB.wallet.walletId);
      assert.equal(selected.hero, m.heroB.wallet.walletId);
      assert.equal(selected.delivery.by, m.heroB.wallet.walletId);
      assert.equal(selected.delivery.marker, 'sel-b');
      const settledSel = await settleQuest(m.client.store, deal.id, 'manual', {
        outcome: 'release', party: m.client.wallet.walletId, reason: 'selected B',
        signers: { client: m.client.wallet, hero: m.heroB.wallet },
        mirrors: [m.heroA.store, m.heroB.store],
      });
      assert.equal(settledSel.state, 'settled');
      assert.deepEqual(settledSel.record.parties, [m.client.wallet.walletId, m.heroB.wallet.walletId]);
      const receiptSel = makeDealReceipt({
        deal: settledSel,
        clientPublicKey: publicKeyB64(m.client.wallet),
        heroPublicKey: publicKeyB64(m.heroB.wallet),
      });
      const receiptSelCheck = verifyDealReceipt(receiptSel);
      assert.equal(receiptSelCheck.ok, true, `selected executor receipt verifies: ${receiptSelCheck.errors.join('; ')}`);
      assert.equal(m.heroB.store.get(deal.id).recordHash, settledSel.recordHash);
    }

    // 4c. fallback: first *valid delivery* wins regardless of who accepted first;
    // rejecting that delivery promotes the substitute. Also a rejected candidate cannot reaccept.
    {
      const m = prepareMulti('fallback', 'fallback');
      const deal = await postMulti(m, 'fallback', 'fallback');
      // heroB accepted second but delivers first: fallback must still accept its delivery.
      const firstByB = deliverQuest(m.client.store, deal.id, m.heroB.wallet.walletId, {
        mirrors: [m.heroA.store, m.heroB.store], note: 'B first valid delivery', marker: 'fb-b0',
      });
      assert.equal(firstByB.executorWinner, m.heroB.wallet.walletId, 'first valid delivery wins even if accepted second');
      assert.throws(
        () => deliverQuest(m.client.store, deal.id, m.heroA.wallet.walletId, {
          mirrors: [m.heroA.store], note: 'late', marker: 'fb-a0',
        }),
        /already delivered/i,
      );
      const rejected = rejectExecutorQuest(m.client.store, deal.id, m.client.wallet.walletId, m.heroB.wallet.walletId, {
        reason: 'not acceptable', mirrors: [m.heroA.store, m.heroB.store],
      });
      assert.equal(rejected.hero, m.heroA.wallet.walletId, 'fallback substitute promoted');
      assert.equal(rejected.delivery ?? null, null, 'rejected delivery cleared');
      assert.equal(rejected.executorWinner ?? null, null);
      assert.equal(rejected.executorCandidates.find((c) => c.hero === m.heroB.wallet.walletId).status, 'rejected');
      assert.ok((rejected.log || []).some((e) => e.event === 'executor delivery rejected' && e.replacement === m.heroA.wallet.walletId));
      assert.throws(
        () => acceptQuest(m.client.store, deal.id, m.heroB.wallet.walletId, { signer: m.heroB.wallet }),
        /rejected/,
        'rejected executor cannot reaccept',
      );
      assert.throws(
        () => rejectExecutorQuest(m.client.store, deal.id, m.heroA.wallet.walletId, m.heroA.wallet.walletId),
        /only the client/i,
      );
      const subDelivered = deliverQuest(m.client.store, deal.id, m.heroA.wallet.walletId, {
        mirrors: [m.heroA.store, m.heroB.store], note: 'substitute done', marker: 'fb-a',
      });
      assert.equal(subDelivered.executorWinner, m.heroA.wallet.walletId);
      assert.equal(subDelivered.delivery.by, m.heroA.wallet.walletId);
      const settledFb = await settleQuest(m.client.store, deal.id, 'manual', {
        outcome: 'release', party: m.client.wallet.walletId, reason: 'substitute delivered',
        signers: { client: m.client.wallet, hero: m.heroA.wallet },
        mirrors: [m.heroA.store, m.heroB.store],
      });
      assert.equal(settledFb.state, 'settled');
      assert.deepEqual(settledFb.record.parties, [m.client.wallet.walletId, m.heroA.wallet.walletId]);
    }

    // 4d. switch executor plugin on an existing posted deal without touching clientSig.
    {
      const c = mkWallet('switch-client');
      const a = mkWallet('switch-a');
      const b = mkWallet('switch-b');
      const deal = await postBasic(c, { title: 'switchable executor plugin' });
      const sigBefore = deal.clientSig;
      const snapBefore = JSON.stringify(dealSnapshot(deal));
      const switched = applyDealExecutorPlugin(c.store, deal.id, 'race', {
        candidates: [a.wallet.walletId, b.wallet.walletId], caller: c.wallet.walletId,
      });
      assert.equal(switched.executorPlugin, 'race');
      assert.equal(switched.executorCandidates.length, 2);
      assert.equal(switched.clientSig, sigBefore);
      assert.equal(JSON.stringify(dealSnapshot(switched)), snapBefore);
      assert.equal(verify(root, c.wallet.walletId, dealSnapshot(switched), switched.clientSig), true);
      const switched2 = applyDealExecutorPlugin(c.store, deal.id, 'client-select', { caller: c.wallet.walletId });
      assert.equal(switched2.executorPlugin, 'client-select');
      assert.equal(switched2.executorMode, 'client-select');
      assert.equal(switched2.clientSig, sigBefore);
      assert.ok((switched2.log || []).some((e) => e.event === 'executor plugin selected' && e.plugin === 'client-select'));
    }
  }

  // ===== 5. Split-deliverable plugins =====
  {
    // 5a. threshold-shares: k-of-n K shares; raw shares stay local-only.
    const client = mkWallet('split-client');
    const bob = mkWallet('split-bob');
    const carol = mkWallet('split-carol');
    const dave = mkWallet('split-dave');
    const secretBytes = Buffer.from('threshold split plaintext with enough entropy 0123456789');
    const thresholdPath = join(root, 'threshold.bin');
    writeFileSync(thresholdPath, secretBytes);
    const pubBob = generateX25519Pair().publicB64;
    const pubCarol = generateX25519Pair().publicB64;
    const pubDave = generateX25519Pair().publicB64;
    const dTh = await postBasic(client, {
      title: 'threshold split',
      filePath: thresholdPath,
      deliverable: {
        plugin: 'threshold-shares',
        threshold: 2,
        recipients: [
          { id: bob.wallet.walletId, publicKey: pubBob },
          { id: carol.wallet.walletId, publicKey: pubCarol },
          { id: dave.wallet.walletId, publicKey: pubDave },
        ],
      },
    });
    assert.equal(dTh.deliverable.mode, 'threshold-shares');
    assert.equal(dTh.deliverable.plugin, 'threshold-shares');
    assert.equal(dTh.deliverable.split.k, 2);
    assert.equal(dTh.deliverable.split.n, 3);
    const splitTh = dTh.deliverable.split;
    assert.equal(splitTh.shares.length, 3);
    for (const s of splitTh.shares) {
      assert.equal(typeof s.recipient, 'string');
      assert.match(s.commitment, /^[0-9a-f]{64}$/);
      assert.ok(s.capsule && s.capsuleCommit, 'recipient capsule exposed in public split metadata');
      assert.equal('share' in s, false, 'raw share never in public share entries');
    }
    assert.ok(splitTh.localSharesRef.startsWith('splits/'));
    const localSharesFile = join(client.store.root, splitTh.localSharesRef);
    assert.equal(existsSync(localSharesFile), true, 'raw shares stored locally');
    const localShares = JSON.parse(readFileSync(localSharesFile, 'utf8')).shares;
    assert.equal(localShares.length, 3);
    const rawShareHexes = localShares.map((s) => s.share);
    for (const hex of rawShareHexes) {
      assert.equal(typeof hex, 'string');
      assert.equal(hex.length, 64);
      assert.equal(JSON.stringify(dTh).includes(hex), false, 'raw share absent from deal metadata');
      assert.equal(JSON.stringify(makeDealCard(client.wallet, dTh)).includes(hex), false,
        'raw share absent from public deal card');
    }
    for (let i = 0; i < 3; i++) {
      assert.equal(sha256(Buffer.from(localShares[i].share, 'hex')), splitTh.shares[i].commitment,
        'commitment binds local share without exposing it');
    }
    const thPlugin = getDeliverablePlugin('threshold-shares');
    const rawK = escrow.exportKey(client.store.root, splitTh.asset);
    const rec01 = thPlugin.reconstruct({ split: splitTh, shares: localShares.slice(0, 2), k: 2 });
    const rec12 = thPlugin.reconstruct({ split: splitTh, shares: localShares.slice(1, 3), k: 2 });
    assert.equal(keyCommit(rawK), splitTh.keyCommit);
    assert.deepEqual(rec01, rawK, 'any k=2 shares reconstruct K');
    assert.deepEqual(rec12, rawK, 'different k=2 subset reconstructs same K');
    const recViaRef = thPlugin.reconstruct({ split: splitTh, root: client.store.root, k: 2 });
    assert.deepEqual(recViaRef, rawK, 'localSharesRef reconstruct works');
    assert.throws(() => thPlugin.reconstruct({ split: splitTh, shares: localShares.slice(0, 1), k: 2 }),
      /not enough shares/);

    // 5b. plaintext-chunks: each trustee gets only one independently encrypted chunk.
    const chunkBytes = Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZ012345');
    const chunkPath = join(root, 'chunks.bin');
    writeFileSync(chunkPath, chunkBytes);
    const dCh = await postBasic(client, {
      title: 'plaintext chunks split',
      filePath: chunkPath,
      deliverable: { plugin: 'plaintext-chunks', recipients: [bob.wallet.walletId, carol.wallet.walletId] },
    });
    assert.equal(dCh.deliverable.mode, 'plaintext-chunks');
    assert.equal(dCh.asset.kind, 'split-file');
    assert.equal(dCh.asset.sha256, sha256(chunkBytes));
    assert.equal(dCh.asset.chunkCount, 2);
    assert.ok(dCh.asset.chunks.every((c) => !('ref' in c) && !('keyRef' in c)),
      'public asset metadata carries no local chunk locators');
    const splitCh = dCh.deliverable.split;
    assert.equal(splitCh.chunks.length, 2);
    assert.notEqual(splitCh.chunks[0].keyCommit, splitCh.chunks[1].keyCommit, 'chunks use independent keys');
    assert.notEqual(splitCh.chunks[0].ciphertextSha256, splitCh.chunks[1].ciphertextSha256);
    const part0 = escrow.decryptToBuffer(client.store.root, splitCh.chunks[0].asset);
    const part1 = escrow.decryptToBuffer(client.store.root, splitCh.chunks[1].asset);
    assert.ok(part0.length < chunkBytes.length && part1.length < chunkBytes.length, 'no chunk is full asset');
    assert.equal(part0.toString().includes('ABCDEFGHIJKLMNOPQRSTUVWXYZ') && part0.length === chunkBytes.length, false);
    assert.deepEqual(Buffer.concat([part0, part1]), chunkBytes, 'chunks reconstruct original');
    assert.deepEqual(getDeliverablePlugin('plaintext-chunks').reconstruct({ split: splitCh, root: client.store.root }), chunkBytes);
    assert.ok(splitCh.chunks.every((c) => c.recipient === bob.wallet.walletId || c.recipient === carol.wallet.walletId));

    // 5c. full-copy-capsules: each recipient gets an independent full copy + key capsule.
    const fullPath = join(root, 'full.bin');
    const fullBytes = Buffer.from('full copy plaintext for two independent capsules');
    writeFileSync(fullPath, fullBytes);
    const dFull = await postBasic(client, {
      title: 'full copy capsules split',
      filePath: fullPath,
      deliverable: {
        plugin: 'full-copy-capsules',
        recipients: [
          { id: bob.wallet.walletId, publicKey: generateX25519Pair().publicB64 },
          { id: carol.wallet.walletId, publicKey: generateX25519Pair().publicB64 },
        ],
      },
    });
    assert.equal(dFull.deliverable.mode, 'full-copy-capsules');
    const splitFull = dFull.deliverable.split;
    assert.equal(splitFull.copies.length, 2);
    assert.notEqual(splitFull.copies[0].asset.ref, splitFull.copies[1].asset.ref, 'independent ciphertexts');
    assert.notEqual(splitFull.copies[0].keyCommit, splitFull.copies[1].keyCommit, 'independent K per copy');
    assert.notEqual(splitFull.copies[0].ciphertextSha256, splitFull.copies[1].ciphertextSha256);
    for (const copy of splitFull.copies) {
      assert.ok(copy.capsule && copy.capsuleCommit, 'independent key capsule present');
      assert.equal(copy.sha256, sha256(fullBytes));
      assert.deepEqual(escrow.decryptToBuffer(client.store.root, copy.asset), fullBytes);
    }
    const fullPlugin = getDeliverablePlugin('full-copy-capsules');
    assert.deepEqual(fullPlugin.reconstruct({ split: splitFull, index: 0, root: client.store.root }), fullBytes);
    assert.deepEqual(fullPlugin.reconstruct({ split: splitFull, index: 1, root: client.store.root }), fullBytes);

    // 5d. attach a split plugin to an existing deal without changing signed snapshot.
    const plain = await postBasic(client, { title: 'attach split later', filePath: fullPath });
    const sigBefore = plain.clientSig;
    const snapBefore = JSON.stringify(dealSnapshot(plain));
    const attached = await applyDealDeliverablePlugin(client.store, plain.id, 'full-copy-capsules', {
      recipients: [bob.wallet.walletId, carol.wallet.walletId],
      caller: client.wallet.walletId,
    });
    assert.equal(attached.deliverable.mode, 'full-copy-capsules');
    assert.equal(attached.deliverable.split.copies.length, 2);
    assert.equal(attached.clientSig, sigBefore);
    assert.equal(JSON.stringify(dealSnapshot(attached)), snapBefore);
    assert.equal(verify(root, client.wallet.walletId, dealSnapshot(attached), attached.clientSig), true);
    assert.ok((attached.log || []).some((e) => e.event === 'deliverable plugin selected'));

    // 5e. Failed split deals burn ALL ciphertexts/keys (including local threshold shares),
    // while preserving the failure record/hash and the recipients' split metadata.
    const failCases = [
      {
        title: 'threshold split failure burn', filePath: thresholdPath,
        deliverable: {
          plugin: 'threshold-shares', threshold: 2,
          recipients: [bob.wallet.walletId, carol.wallet.walletId, dave.wallet.walletId],
        },
      },
      {
        title: 'chunks split failure burn', filePath: chunkPath,
        deliverable: { plugin: 'plaintext-chunks', recipients: [bob.wallet.walletId, carol.wallet.walletId] },
      },
      {
        title: 'full copy split failure burn', filePath: fullPath,
        deliverable: {
          plugin: 'full-copy-capsules',
          recipients: [bob.wallet.walletId, carol.wallet.walletId],
        },
      },
    ];
    for (const cfg of failCases) {
      const splitDeal = await postBasic(client, cfg);
      const splitObj = splitDeal.deliverable.split;
      const assetsToBurn = [
        splitDeal.asset,
        ...(splitObj.chunks || []).map((c) => c.asset),
        ...(splitObj.copies || []).map((c) => c.asset),
      ].filter(Boolean);
      const localShares = splitObj.localSharesRef ? join(client.store.root, splitObj.localSharesRef) : null;
      if (localShares) assert.equal(existsSync(localShares), true);
      acceptQuest(client.store, splitDeal.id, bob.wallet.walletId, {
        signer: bob.wallet, mirrors: [bob.store],
      });
      submitEvidence(client.store, splitDeal.id, bob.wallet.walletId, 'work missing', { mirrors: [bob.store] });
      const failedSplit = await settleQuest(client.store, splitDeal.id, 'mock', {
        signers: { client: client.wallet, hero: bob.wallet }, mirrors: [bob.store],
      });
      assert.equal(failedSplit.state, 'failed', `${cfg.title} fails`);
      assert.equal(failedSplit.record.outcome, 'refund');
      assert.ok(failedSplit.recordHash, `${cfg.title} locks recordHash`);
      assert.equal(bob.store.get(splitDeal.id).recordHash, failedSplit.recordHash, `${cfg.title} mirrors record`);
      for (const a of assetsToBurn) {
        assert.equal(escrow.verify(client.store.root, a).found, false, `${cfg.title} burns ciphertext`);
        assert.equal(escrow.hasCiphertext(client.store.root, a), false, `${cfg.title} ciphertext absent`);
        if (a.keyRef) {
          assert.throws(() => escrow.exportKey(client.store.root, a), /file key not found/,
            `${cfg.title} burns local key file`);
        }
      }
      if (localShares) assert.equal(existsSync(localShares), false, `${cfg.title} burns local raw K shares`);
      assert.equal(failurePrompt(failedSplit).action.requiresClientAuthorization, true);
    }
  }

  // ===== 6. Old-contract migration preserves signatures/recordHash, old deals can use new plugins =====
  {
    const client = mkWallet('old-client', 'old contract payload');
    const hero = mkWallet('old-hero');
    // Simulate a posted deal created by an older build (old appVersion, old snapshot).
    const d = await postQuest(client.store, {
      client: client.wallet.walletId,
      title: 'old posted contract',
      filePath: client.money,
      faceValue: '1 图片币',
      terms: 'old terms',
    });
    d.appVersion = '0.2.9';
    d.proto = 1;
    delete d.pluginCapabilities;
    delete d.reissueSource;
    d.clientSig = walletSign(client.wallet, dealSnapshot(d));
    d.log[0].sig = d.clientSig;
    client.store.persist();
    const oldSnapshotJson = JSON.stringify(dealSnapshot(d));
    const oldClientSig = d.clientSig;

    const reopened = new DealStore(client.wallet.dir);
    const loaded = reopened.get(d.id);
    assert.equal(loaded.appVersion, '0.2.9', 'migration never rewrites original appVersion');
    assert.equal(loaded.migratedTo, VERSION);
    assert.ok(loaded.migratedAt);
    assert.equal(loaded.pluginCapabilities.schema, 'logideal-plugin-capabilities@1');
    assert.ok(loaded.pluginCapabilities.executorPlugins.includes('race'));
    assert.ok(loaded.pluginCapabilities.deliverablePlugins.includes('threshold-shares'));
    assert.equal(loaded.pluginCapabilities.localCrackingRisk, 'logideal-local-cracking-risk@1');
    assert.deepEqual(loaded.pluginCapabilities.futureTopologyBoundaries,
      ['one-to-many', 'many-to-one', 'many-to-many']);
    assert.ok(loaded.log.some((e) => e.event === 'version-migrated' && e.from === '0.2.9' && e.to === VERSION));
    assert.ok(loaded.log.some((e) => e.event === 'plugins-aligned'));
    assert.equal(loaded.clientSig, oldClientSig, 'clientSig byte-identical after migration');
    assert.equal(JSON.stringify(dealSnapshot(loaded)), oldSnapshotJson, 'signed snapshot byte-identical');
    assert.equal(verify(root, client.wallet.walletId, dealSnapshot(loaded), loaded.clientSig), true,
      'old signature still verifies after migration');

    // Old deals can opt into new executor/deliverable plugins without touching the signature.
    const oldHeroB = mkWallet('old-hero-b');
    const withExec = applyDealExecutorPlugin(reopened, d.id, 'fallback', {
      candidates: [hero.wallet.walletId, oldHeroB.wallet.walletId], caller: client.wallet.walletId,
    });
    assert.equal(withExec.executorPlugin, 'fallback');
    assert.equal(withExec.clientSig, oldClientSig);
    assert.equal(JSON.stringify(dealSnapshot(withExec)), oldSnapshotJson);
    const withSplit = await applyDealDeliverablePlugin(reopened, d.id, 'plaintext-chunks', {
      recipients: [hero.wallet.walletId, oldHeroB.wallet.walletId], caller: client.wallet.walletId,
    });
    assert.equal(withSplit.deliverable.mode, 'plaintext-chunks');
    assert.equal(withSplit.clientSig, oldClientSig);
    assert.equal(JSON.stringify(dealSnapshot(withSplit)), oldSnapshotJson);
    assert.equal(verify(root, client.wallet.walletId, dealSnapshot(withSplit), withSplit.clientSig), true);

    // Old settled contract with record/recordHash: reload migration keeps record bytes and receipt verifiable.
    const oldClient2 = mkWallet('old2-client', 'old settled payload');
    const oldHero2 = mkWallet('old2-hero');
    const d2 = await postQuest(oldClient2.store, {
      client: oldClient2.wallet.walletId,
      title: 'old settled contract',
      filePath: oldClient2.money,
      faceValue: '1 图片币',
      terms: 'deliver',
    });
    d2.appVersion = '0.2.9';
    d2.proto = 1;
    delete d2.pluginCapabilities;
    delete d2.reissueSource;
    d2.clientSig = walletSign(oldClient2.wallet, dealSnapshot(d2));
    d2.log[0].sig = d2.clientSig;
    oldClient2.store.persist();
    acceptQuest(oldClient2.store, d2.id, oldHero2.wallet.walletId, {
      signer: oldHero2.wallet, mirrors: [oldHero2.store],
    });
    submitEvidence(oldClient2.store, d2.id, oldHero2.wallet.walletId, 'fulfilled', { mirrors: [oldHero2.store] });
    const oldSettled = await settleQuest(oldClient2.store, d2.id, 'mock', {
      signers: { client: oldClient2.wallet, hero: oldHero2.wallet }, mirrors: [oldHero2.store],
    });
    assert.equal(oldSettled.state, 'settled');
    assert.equal(oldSettled.record.appVersion, '0.2.9');
    const recordJson = JSON.stringify(oldSettled.record);
    const recordHash = oldSettled.recordHash;
    const sigs = {
      clientSig: oldSettled.clientSig,
      heroSig: oldSettled.heroSig,
      confirmed: JSON.stringify(oldSettled.record.settleConfirmedSig),
    };
    const settledSnapshotJson = JSON.stringify(dealSnapshot(oldSettled));
    const receiptBefore = makeDealReceipt({
      deal: oldSettled,
      clientPublicKey: publicKeyB64(oldClient2.wallet),
      heroPublicKey: publicKeyB64(oldHero2.wallet),
    });
    assert.equal(verifyDealReceipt(receiptBefore).ok, true, 'old settled receipt verifies before reload');

    // Rewrite persisted copies as an old build: no migration metadata, legacy appVersion.
    for (const w of [oldClient2, oldHero2]) {
      const file = join(w.wallet.dir, 'store.json');
      const disk = JSON.parse(readFileSync(file, 'utf8'));
      const stored = disk[d2.id];
      delete stored.migratedTo;
      delete stored.migratedAt;
      delete stored.pluginCapabilities;
      stored.log = stored.log.filter((e) => e.event !== 'version-migrated' && e.event !== 'plugins-aligned');
      writeFileSync(file, JSON.stringify(disk, null, 2));
    }
    const reloadedClient = new DealStore(oldClient2.wallet.dir);
    const reloadedHero = new DealStore(oldHero2.wallet.dir);
    const loadedClient = reloadedClient.get(d2.id);
    const loadedHero = reloadedHero.get(d2.id);
    for (const copy of [loadedClient, loadedHero]) {
      assert.equal(copy.appVersion, '0.2.9');
      assert.equal(copy.migratedTo, VERSION);
      assert.ok(copy.pluginCapabilities);
      assert.equal(JSON.stringify(copy.record), recordJson, 'migrated record bytes unchanged');
      assert.equal(copy.recordHash, recordHash, 'migrated recordHash unchanged');
      assert.equal(copy.clientSig, sigs.clientSig);
      assert.equal(copy.heroSig, sigs.heroSig);
      assert.equal(JSON.stringify(copy.record.settleConfirmedSig), sigs.confirmed);
      assert.equal(JSON.stringify(dealSnapshot(copy)), settledSnapshotJson, 'signed settled snapshot unchanged');
    }
    const receiptAfter = makeDealReceipt({
      deal: loadedClient,
      clientPublicKey: publicKeyB64(oldClient2.wallet),
      heroPublicKey: publicKeyB64(oldHero2.wallet),
    });
    const rvAfter = verifyDealReceipt(receiptAfter);
    assert.equal(rvAfter.ok, true, `old settled receipt still verifies: ${rvAfter.errors.join('; ')}`);
    assert.equal(receiptAfter.recordHash, recordHash);

    // Even older contracts without an appVersion field migrate on Store load
    // (before any get call), without inventing an appVersion or changing signatures.
    const legacyClient = mkWallet('legacy-client', 'legacy payload');
    const legacyDeal = await postQuest(legacyClient.store, {
      client: legacyClient.wallet.walletId,
      title: 'legacy contract without appVersion',
      filePath: legacyClient.money,
      faceValue: '1 图片币',
      terms: 'legacy terms',
    });
    delete legacyDeal.appVersion;
    delete legacyDeal.pluginCapabilities;
    delete legacyDeal.reissueSource;
    legacyDeal.clientSig = walletSign(legacyClient.wallet, dealSnapshot(legacyDeal));
    legacyDeal.log[0].sig = legacyDeal.clientSig;
    legacyClient.store.persist();
    const legacySnapshot = JSON.stringify(dealSnapshot(legacyDeal));
    const legacyStore = new DealStore(legacyClient.wallet.dir);
    const autoMigrated = legacyStore.deals[legacyDeal.id];
    assert.ok(autoMigrated, 'legacy deal loaded by constructor');
    assert.equal(autoMigrated.migratedTo, VERSION, 'constructor migrates legacy deal on load');
    assert.equal(autoMigrated.appVersion, undefined, 'migration does not invent appVersion');
    assert.ok(autoMigrated.pluginCapabilities?.executorPlugins.includes('race'));
    assert.equal(JSON.stringify(dealSnapshot(autoMigrated)), legacySnapshot, 'legacy snapshot unchanged');
    assert.equal(verify(root, legacyClient.wallet.walletId, dealSnapshot(autoMigrated), autoMigrated.clientSig), true);
  }

  // ===== 7. REST discovery/plugin/split integration =====
  {
    const apiRoot = join(root, 'api');
    mkdirSync(apiRoot, { recursive: true });
    const apiMoney = join(apiRoot, 'money.bin');
    writeFileSync(apiMoney, 'api split money bytes');
    const server = startApi({ port: 0, root: apiRoot, opencodeProbe: async () => null });
    await new Promise((res) => server.once('listening', res));
    const base = `http://127.0.0.1:${server.address().port}`;
    const get = (path) => fetch(base + path).then((r) => r.json());
    const post = (path, body) => fetch(base + path, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}),
    }).then((r) => r.json());
    try {
      const meta = await get('/meta');
      assert.equal(meta.localCrackingRisk.schema, 'logideal-local-cracking-risk@1');
      assert.equal(meta.localCrackingRisk.perDealRandomKeyBytes, 32);
      assert.equal(meta.localCrackingRisk.extraRounds, 0);
      assert.deepEqual(meta.futureTopologyBoundaries.map((x) => x.id),
        ['one-to-many', 'many-to-one', 'many-to-many']);
      assert.ok(meta.executorPlugins.some((p) => p.name === 'race'));
      assert.ok(meta.executorPlugins.some((p) => p.name === 'client-select'));
      assert.ok(meta.executorPlugins.some((p) => p.name === 'fallback'));
      assert.ok(meta.deliverablePlugins.some((p) => p.name === 'threshold-shares'));
      assert.ok(meta.deliverablePlugins.some((p) => p.name === 'plaintext-chunks'));
      assert.ok(meta.deliverablePlugins.some((p) => p.name === 'full-copy-capsules'));

      const plugins = await get('/plugins');
      assert.ok(Array.isArray(plugins.executorPlugins));
      assert.ok(Array.isArray(plugins.deliverablePlugins));
      assert.equal(plugins.localCrackingRisk.schema, 'logideal-local-cracking-risk@1');
      assert.ok(Array.isArray(plugins.futureTopologyBoundaries));

      const disabled = await post('/plugins', { executorAction: 'disable', name: 'fallback' });
      assert.equal(disabled.executorPlugins.find((p) => p.name === 'fallback').enabled, false);
      const enabled = await post('/plugins', { executorAction: 'enable', name: 'fallback' });
      assert.equal(enabled.executorPlugins.find((p) => p.name === 'fallback').enabled, true);

      const alice = await post('/wallets', { name: 'alice' });
      const bob = await post('/wallets', { name: 'bob' });
      const carol = await post('/wallets', { name: 'carol' });
      const created = await post('/deals', {
        wallet: alice.name,
        title: 'API threshold split',
        filePath: apiMoney,
        faceValue: '1 图片币',
        terms: 'deliver',
        deliverable: {
          plugin: 'threshold-shares',
          threshold: 2,
          recipients: [bob.walletId, carol.walletId],
        },
      });
      assert.equal(created.deliverable.mode, 'threshold-shares');
      assert.equal(created.deliverable.split.shares.length, 2);
      assert.ok(created.deliverable.split.shares.every((s) => !('share' in s)));
      await post(`/deals/${created.id}/accept`, { wallet: bob.name, push: false });
      const settled = await post(`/deals/${created.id}/settle`, {
        wallet: alice.name, adjudicator: 'manual', outcome: 'release',
        reason: 'API threshold settled', party: alice.name, push: false,
      });
      assert.equal(settled.state, 'settled');
      const dl = await fetch(`${base}/deals/${created.id}/download?party=${bob.walletId}`);
      assert.equal(dl.status, 403, 'threshold split recipient cannot download whole asset alone');
      const dlErr = await dl.json();
      assert.match(dlErr.error, /threshold-shares/i);

      const execDeal = await post('/deals', {
        wallet: alice.name,
        title: 'API multi executor metadata',
        filePath: apiMoney,
        faceValue: '1 图片币',
        terms: 'deliver',
        executorPlugin: 'race',
        executorCandidates: [bob.walletId, carol.walletId],
      });
      assert.equal(execDeal.executorPlugin, 'race');
      assert.equal(execDeal.executorCandidates.length, 2);
      const switched = await post(`/deals/${execDeal.id}/executor-plugin`, {
        wallet: alice.name, plugin: 'fallback',
      });
      assert.equal(switched.executorPlugin, 'fallback');

      const plainDeal = await post('/deals', {
        wallet: alice.name,
        title: 'API attach deliverable plugin',
        filePath: apiMoney,
        faceValue: '1 图片币',
        terms: 'deliver',
      });
      const attached = await post(`/deals/${plainDeal.id}/deliverable-plugin`, {
        wallet: alice.name,
        plugin: 'full-copy-capsules',
        recipients: [bob.walletId, carol.walletId],
      });
      assert.equal(attached.deliverable.mode, 'full-copy-capsules');
      assert.equal(attached.deliverable.split.copies.length, 2);
    } finally {
      await new Promise((res) => server.close(res));
    }
  }

  console.log('ok next-version passed (risk+boundaries/failure-prompt+reissue/plugin-registries/executor-modes/split-modes+migration/API meta+plugins)');
} finally {
  rmSync(root, { recursive: true, force: true });
}
