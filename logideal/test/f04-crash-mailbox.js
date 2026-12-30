// F-04 crash injection + durable folder mailbox tests.
//
// Covers the two crash windows requested in docs/FEEDBACK.md F-04:
//   1. after deliver, before settle: restart must show accepted-but-unsettled
//      (never success); retried deliver with the same marker is an idempotent
//      no-op; settle can still proceed exactly once.
//   2. after settle, before the counterparty copy/confirmation is synced:
//      retried settle returns the same final record/recordHash; both wallets
//      converge on the same recordHash.
// And the folder mailbox:
//   - write temp -> fsync -> atomic rename into content-addressed name
//   - temp/partial/corrupt entries are ignored or quarantined, never half-applied
//   - duplicate/out-of-order mailbox messages replay to the same state
import { strict as assert } from 'node:assert';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync,
  readdirSync, renameSync, unlinkSync, rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import {
  DealStore, createWallet, postQuest, acceptQuest, submitEvidence,
  deliverQuest, settleQuest, normalizeDeadlines, dealSnapshot,
  failurePrompt, createDealFileKey, makePairCard, addPeerFromCard,
  makeDealCard, makeAcceptCard, makeEvidenceCard, escrow,
} from '../src/index.js';
import { ensureCourier, pushCardToPeer, pullCards } from '../src/courier.js';
import { sendBox, receiveBoxes, ackBoxes, folderChannel } from '../src/transports.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-f04-'));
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

function makeWallets(tag) {
  const client = createWallet(root, `client-${tag}`);
  const hero = createWallet(root, `hero-${tag}`);
  const clientStore = new DealStore(client.dir);
  const heroStore = new DealStore(hero.dir);
  const money = join(root, `money-${tag}.bin`);
  writeFileSync(money, Buffer.from(`f04 money ${tag} ${'x'.repeat(32)}`));
  return { client, hero, clientStore, heroStore, money };
}

async function acceptedDeal(w, tag) {
  const d = await postQuest(w.clientStore, {
    client: w.client.walletId,
    title: `F-04 ${tag}`,
    filePath: w.money,
    faceValue: '1 图片币',
    terms: 'deliver the file',
    signer: w.client,
    deadlines: deadlines(),
  });
  acceptQuest(w.clientStore, d.id, w.hero.walletId, {
    signer: w.hero,
    mirrors: [w.heroStore],
  });
  return d;
}

try {
  // ===== 1. Crash after deliver, before settle =====
  {
    const w = makeWallets('deliver');
    const d = await acceptedDeal(w, 'deliver');
    const delivered = deliverQuest(w.clientStore, d.id, w.hero.walletId, {
      mirrors: [w.heroStore],
      note: 'worker says done',
      marker: 'deliver-marker-1',
    });
    assert.equal(delivered.state, 'accepted', 'deliver keeps deal accepted');
    assert.equal(delivered.delivery.marker, 'deliver-marker-1');
    assert.equal(delivered.record, undefined, 'deliver never creates a final record');
    assert.equal(delivered.recordHash, undefined, 'deliver never creates recordHash');
    assert.equal(delivered.verdict ?? null, null, 'deliver never creates verdict');
    assert.equal(failurePrompt(delivered), null, 'accepted-unsettled is not failure');

    // Restart: fresh stores load only from disk.
    const clientAfterRestart = new DealStore(w.client.dir);
    const heroAfterRestart = new DealStore(w.hero.dir);
    const restarted = clientAfterRestart.get(d.id);
    const heroRestarted = heroAfterRestart.get(d.id);
    for (const copy of [restarted, heroRestarted]) {
      assert.equal(copy.state, 'accepted', 'after restart deal is visibly accepted-but-unsettled');
      assert.ok(copy.delivery && copy.delivery.marker === 'deliver-marker-1', 'delivery marker survived restart');
      assert.equal(copy.record, undefined, 'restart never reports success');
      assert.equal(copy.recordHash, undefined, 'restart has no final recordHash');
      assert.equal(copy.verdict ?? null, null, 'restart has no verdict');
    }

    // Retried deliver with the same marker is an idempotent no-op.
    const evidenceBefore = restarted.evidence.length;
    const logBefore = restarted.log.length;
    const atBefore = restarted.delivery.at;
    const retriedDeliver = deliverQuest(clientAfterRestart, d.id, w.hero.walletId, {
      mirrors: [heroAfterRestart],
      note: 'worker says done',
      marker: 'deliver-marker-1',
    });
    assert.equal(retriedDeliver.delivery.at, atBefore, 'same-marker retry keeps original delivery time');
    assert.equal(retriedDeliver.delivery.marker, 'deliver-marker-1');
    assert.equal(retriedDeliver.evidence.length, evidenceBefore, 'same-marker retry adds no duplicate evidence');
    assert.equal(retriedDeliver.log.length, logBefore, 'same-marker retry adds no duplicate log entry');
    assert.equal(retriedDeliver.record, undefined, 'same-marker retry still does not settle');
    assert.equal(heroAfterRestart.get(d.id).delivery.marker, 'deliver-marker-1', 'sync converges hero copy');
    assert.throws(
      () => deliverQuest(clientAfterRestart, d.id, w.hero.walletId, { mirrors: [heroAfterRestart], marker: 'different-marker' }),
      /already marked delivered/,
      'a different marker is not silently accepted',
    );

    // Settle can proceed exactly once from that state.
    submitEvidence(clientAfterRestart, d.id, w.hero.walletId, 'fulfilled after restart', {
      mirrors: [heroAfterRestart],
    });
    const settled = await settleQuest(clientAfterRestart, d.id, 'mock', {
      signers: { client: w.client, hero: w.hero },
      mirrors: [heroAfterRestart],
    });
    assert.equal(settled.state, 'settled', 'settle proceeds after restart');
    assert.equal(settled.record.outcome, 'release');
    assert.ok(settled.recordHash, 'final recordHash created exactly once');
    assert.equal(heroAfterRestart.get(d.id).recordHash, settled.recordHash, 'hero copy converges on recordHash');
    const settledHash = settled.recordHash;
    const settledLogCount = settled.log.filter((e) => e.event === 'settled').length;
    assert.equal(settledLogCount, 1, 'settled event recorded once');

    // Retried settle (even after restart, even with different adjudicator/signers) is idempotent.
    const clientAgain = new DealStore(w.client.dir);
    const heroAgain = new DealStore(w.hero.dir);
    const retriedSettle = await settleQuest(clientAgain, d.id, 'manual', {
      outcome: 'refund', party: w.client.walletId, reason: 'should not run again',
      signers: {}, mirrors: [heroAgain],
    });
    assert.equal(retriedSettle.state, 'settled', 'retry settle does not flip outcome');
    assert.equal(retriedSettle.recordHash, settledHash, 'retry settle returns same recordHash');
    assert.deepEqual(retriedSettle.record, settled.record, 'retry settle returns same final record');
    assert.equal(retriedSettle.log.filter((e) => e.event === 'settled').length, 1, 'settle executed exactly once');
    assert.equal(heroAgain.get(d.id).recordHash, settledHash, 'both wallets still converge on same recordHash');

    // Same-marker deliver retry after settle still leaves the locked recordHash untouched.
    const retriedDeliverAfterSettle = deliverQuest(clientAgain, d.id, w.hero.walletId, {
      mirrors: [heroAgain],
      marker: 'deliver-marker-1',
    });
    assert.equal(retriedDeliverAfterSettle.recordHash, settledHash, 'post-settle same-marker retry leaves recordHash unchanged');
    assert.equal(retriedDeliverAfterSettle.evidence.length, retriedSettle.evidence.length, 'post-settle retry adds no evidence');
  }

  // ===== 2. Crash after local settle persist, before mirror writes / confirm =====
  {
    const w = makeWallets('settle');
    const d = await acceptedDeal(w, 'settle');
    deliverQuest(w.clientStore, d.id, w.hero.walletId, {
      mirrors: [w.heroStore],
      note: 'done',
      marker: 'settle-marker-1',
    });

    // The mirror throws on persist: simulates a crash after the primary
    // store persisted the final record but before the other wallet received it.
    const staleCopy = JSON.parse(JSON.stringify(w.heroStore.deals));
    let crashed = false;
    const crashingMirror = {
      deals: staleCopy,
      persist() {
        if (!crashed) {
          crashed = true;
          throw new Error('simulated crash before mirror persist');
        }
        return w.heroStore.persist();
      },
    };
    const firstSettle = await settleQuest(w.clientStore, d.id, 'manual', {
      outcome: 'release',
      party: w.client.walletId,
      reason: 'ok',
      signers: { client: w.client, hero: w.hero },
      mirrors: [crashingMirror],
    });
    assert.equal(firstSettle.state, 'settled');
    assert.equal(firstSettle.syncPending, true, 'failed mirror write is marked sync-pending');
    assert.ok(firstSettle.recordHash, 'primary store has final recordHash');

    const clientReload = new DealStore(w.client.dir);
    const heroReload = new DealStore(w.hero.dir);
    const clientCopy = clientReload.get(d.id);
    const heroCopy = heroReload.get(d.id);
    assert.equal(clientCopy.state, 'settled', 'primary reload shows settled');
    assert.equal(clientCopy.recordHash, firstSettle.recordHash, 'persisted recordHash survived');
    assert.equal(heroCopy.record, undefined, 'mirror on disk is still pre-settle');
    assert.equal(heroCopy.state, 'accepted', 'mirror is explicitly unsettled rather than half-applied');

    // Retried settle returns the same final record and converges both wallets.
    const finalA = await settleQuest(clientReload, d.id, 'mock', {
      signers: {}, mirrors: [heroReload],
    });
    assert.equal(finalA.recordHash, firstSettle.recordHash, 'retried settle returns same final recordHash');
    assert.deepEqual(finalA.record, firstSettle.record, 'retried settle returns same final record');
    assert.equal(finalA.log.filter((e) => e.event === 'settled').length, 1, 'settle ran exactly once');
    const finalB = heroReload.get(d.id);
    assert.equal(finalB.state, 'settled', 'mirror now shows settled');
    assert.equal(finalB.recordHash, finalA.recordHash, 'both wallets converge on same recordHash');
    assert.deepEqual(finalB.record, finalA.record, 'both wallets hold the same final record');

    // A second retry after another restart stays stable.
    const finalAgain = await settleQuest(new DealStore(w.client.dir), d.id, 'mock', {
      mirrors: [new DealStore(w.hero.dir)],
    });
    assert.equal(finalAgain.recordHash, finalA.recordHash, 'second retry keeps exact same recordHash');
  }

  // ===== 3. Store persistence ignores leftover temp files and is atomic =====
  {
    const w = makeWallets('store');
    const d = await acceptedDeal(w, 'store');
    const storeFile = join(w.client.dir, 'store.json');
    const goodBefore = JSON.parse(readFileSync(storeFile, 'utf8'));
    // Simulate a crash before rename: a half-written .tmp file exists alongside
    // the previous complete store.json. Readers must ignore the temp file.
    writeFileSync(`${storeFile}.999.tmp`, '{"incomplete":');
    const reopened = new DealStore(w.client.dir);
    assert.equal(reopened.get(d.id).state, 'accepted', 'store loads complete file and ignores partial tmp');
    assert.ok(goodBefore[d.id], 'complete store file still holds the deal');
    unlinkSync(`${storeFile}.999.tmp`); // clear the simulated pre-crash leftover
    // A real persist leaves no temp file behind and writes complete JSON.
    reopened.get(d.id).log.push({ at: new Date().toISOString(), event: 'f04-persist-check' });
    reopened.persist();
    assert.ok(JSON.parse(readFileSync(storeFile, 'utf8'))[d.id], 'store.json stays valid JSON after persist');
    assert.ok(!readdirSync(w.client.dir).some((f) => f.startsWith('store.json.') && f.endsWith('.tmp')),
      'persist cleans up its own temp file');
  }

  // ===== 4. Folder mailbox: content-addressed, atomic, ignores/quarantines partial entries =====
  {
    const folder = join(root, 'mailbox');
    mkdirSync(folder, { recursive: true });
    const ch = folderChannel(folder);
    const boxA = Buffer.from('first complete mailbox message');
    const boxB = Buffer.from('second complete mailbox message');
    const sentA = await sendBox({ channel: ch, secret: null, box: boxA });
    const dupA = await sendBox({ channel: ch, secret: null, box: boxA });
    const sentB = await sendBox({ channel: ch, secret: null, box: boxB });
    assert.equal(sentA.ref, `${sha256(boxA)}.box`);
    assert.equal(dupA.ref, sentA.ref, 'content-addressed send is deduplicated');
    assert.equal(dupA.duplicate, true, 'resending same bytes reports duplicate');
    assert.equal(sentB.ref, `${sha256(boxB)}.box`);
    assert.ok(!readdirSync(folder).some((f) => f.endsWith('.tmp')), 'send leaves no temp file');

    // Crash before rename: only a partial temp file exists. It is ignored.
    const partial = Buffer.from('half-written');
    const tmpName = `.${sha256(partial)}.1234.abcd.tmp`;
    writeFileSync(join(folder, tmpName), partial);
    // Crash in the middle: a misnamed/incomplete named box is quarantined, never half-applied.
    const corruptName = `${'a'.repeat(64)}.box`;
    writeFileSync(join(folder, corruptName), Buffer.from('corrupt content'));
    const received = await receiveBoxes({ channel: ch, secret: null });
    assert.equal(received.messages.length, 2, 'only complete valid boxes are delivered');
    assert.deepEqual(received.messages.map((m) => m.ref).sort(), [sentA.ref, sentB.ref].sort());
    for (const m of received.messages) {
      assert.equal(sha256(m.box), m.ref.slice(0, 64), 'message hash matches content-addressed filename');
      assert.equal(m.sha256, m.ref.slice(0, 64));
    }
    assert.ok(existsSync(join(folder, tmpName)), 'temp file is ignored, not treated as a message');
    assert.equal(existsSync(join(folder, corruptName)), false, 'corrupt named box was moved out');
    assert.ok(readdirSync(folder).some((f) => f.startsWith('.quarantine.') && f.endsWith(corruptName)),
      'corrupt named box is quarantined');

    // Crash on the other side of rename: an empty folder with only a temp file replays nothing.
    const emptyFolder = join(root, 'mailbox-empty');
    mkdirSync(emptyFolder, { recursive: true });
    writeFileSync(join(emptyFolder, `.${sha256(partial)}.tmp`), partial);
    const empty = await receiveBoxes({ channel: folderChannel(emptyFolder), secret: null });
    assert.equal(empty.messages.length, 0, 'temp-only folder has no replayable messages');

    // Ack removes only valid box names; duplicate sends still collapse to one ref.
    const acked = await ackBoxes({ channel: ch, secret: null, refs: [sentA.ref, sentA.ref, tmpName] });
    assert.equal(acked.removed, 1, 'duplicate ref acked once; temp file untouched');
    assert.ok(existsSync(join(folder, tmpName)));
  }

  // ===== 5. Duplicate / out-of-order mailbox cards replay to same state =====
  {
    const rootA = join(root, 'courier-a');
    const rootB = join(root, 'courier-b');
    mkdirSync(rootA, { recursive: true });
    mkdirSync(rootB, { recursive: true });
    const inboxA = join(rootA, 'inbox');
    const inboxB = join(rootB, 'inbox');
    const alice = createWallet(rootA, 'alice');
    const bob = createWallet(rootB, 'bob');
    const storeA = new DealStore(alice.dir);
    const storeB = new DealStore(bob.dir);
    const money = join(rootA, 'courier-money.txt');
    writeFileSync(money, 'ordered content\n');
    const ca = ensureCourier(rootA);
    const cb = ensureCourier(rootB);
    const ta = { v: 1, kind: 'folder', path: inboxA, pub: ca.identity.pub, mailboxId: ca.identity.mailboxId };
    const tb = { v: 1, kind: 'folder', path: inboxB, pub: cb.identity.pub, mailboxId: cb.identity.mailboxId };
    addPeerFromCard(alice, makePairCard(bob, { transport: tb }));
    addPeerFromCard(bob, makePairCard(alice, { transport: ta }));
    const pullA = () => pullCards({ root: rootA, wallet: alice, store: storeA, channels: [folderChannel(inboxA)] });
    const pullB = () => pullCards({ root: rootB, wallet: bob, store: storeB, channels: [folderChannel(inboxB)] });

    const deal = await postQuest(storeA, {
      client: alice.walletId,
      title: 'mailbox replay',
      terms: 'deliver',
      faceValue: '1 图片币',
      filePath: money,
      designatedHero: bob.walletId,
      signer: alice,
    });
    const dealCard = makeDealCard(alice, deal);
    await pushCardToPeer({ root: rootA, wallet: alice, to: bob.walletId, card: dealCard });
    const gotDeal = await pullB();
    assert.equal(gotDeal.errors.length, 0, JSON.stringify(gotDeal.errors));
    assert.equal(storeB.get(deal.id).state, 'posted');

    // Bob accepts and emits an evidence card. We deliver the evidence card to
    // Alice BEFORE the accept card (out of order for the mailbox receiver).
    const fileKeyPub = createDealFileKey(bob, deal.id);
    acceptQuest(storeB, deal.id, bob.walletId, { signer: bob, fileKeyPub });
    const acceptCard = makeAcceptCard(bob, storeB.get(deal.id));
    const evidenceCard = makeEvidenceCard(bob, storeB.get(deal.id), 'evidence arrived early');
    const earlyPush = await pushCardToPeer({ root: rootB, wallet: bob, to: alice.walletId, card: evidenceCard });
    assert.ok(earlyPush.ref);
    const earlyPull = await pullA();
    assert.equal(earlyPull.imported.length, 0, 'evidence cannot be applied before accept');
    assert.equal(earlyPull.errors.length, 1, 'out-of-order card stays unseen for retry');
    assert.equal(storeA.get(deal.id).state, 'posted', 'out-of-order card did not half-apply');
    assert.equal(storeA.get(deal.id).evidence.length, 0);
    assert.ok(existsSync(join(inboxA, earlyPush.ref)), 'unimported box stays in folder for replay');

    // Now the accept card arrives. Pulls converge even if the evidence card is
    // ordered after or before accept by the content-addressed sort order.
    await pushCardToPeer({ root: rootB, wallet: bob, to: alice.walletId, card: acceptCard });
    await pullA();
    await pullA();
    const converged = storeA.get(deal.id);
    assert.equal(converged.state, 'accepted', 'out-of-order cards eventually replay to accepted');
    assert.equal(converged.hero, bob.walletId);
    assert.equal(converged.evidence.length, 1, 'delayed evidence imported once');
    assert.equal(converged.evidence[0].content, 'evidence arrived early');

    // Duplicated mailbox messages replay to the same state. Send the exact
    // same card bytes again (fresh box, same content) and also replay with a
    // cleared seen-set to simulate a restarted mailbox reader.
    const stateBefore = JSON.stringify({
      state: converged.state,
      hero: converged.hero,
      heroSig: converged.heroSig,
      evidence: converged.evidence,
      log: converged.log,
    });
    const dupPush = await pushCardToPeer({ root: rootB, wallet: bob, to: alice.walletId, card: acceptCard });
    assert.ok(dupPush.ref);
    const replayPull = await pullCards({
      root: rootA, wallet: alice, store: storeA,
      channels: [folderChannel(inboxA)], seen: new Set(),
    });
    assert.equal(replayPull.errors.length, 0, JSON.stringify(replayPull.errors));
    assert.ok(replayPull.imported.some((x) => x.type === 'accept-card' && x.skipped === true),
      'duplicate accept replay is skipped idempotently');
    const stateAfter = storeA.get(deal.id);
    assert.equal(JSON.stringify({
      state: stateAfter.state,
      hero: stateAfter.hero,
      heroSig: stateAfter.heroSig,
      evidence: stateAfter.evidence,
      log: stateAfter.log,
    }), stateBefore, 'duplicate replay leaves the deal state byte-identical');

    // Duplicate evidence box replay is also a no-op, and the contract's
    // encrypted file still decrypts to the original bytes.
    await pushCardToPeer({ root: rootB, wallet: bob, to: alice.walletId, card: evidenceCard });
    const replayEvidence = await pullCards({
      root: rootA, wallet: alice, store: storeA,
      channels: [folderChannel(inboxA)], seen: new Set(),
    });
    assert.equal(replayEvidence.errors.length, 0, JSON.stringify(replayEvidence.errors));
    assert.ok(replayEvidence.imported.some((x) => x.type === 'evidence-card' && x.skipped === true),
      'duplicate evidence replay is skipped idempotently');
    assert.equal(storeA.get(deal.id).evidence.length, 1, 'duplicate evidence not appended twice');
  }

  console.log('ok F-04 crash injection + durable folder mailbox passed (deliver/settle windows, idempotent retries, corpus convergence, atomic store/mailbox, duplicate/out-of-order replay)');
} finally {
  rmSync(root, { recursive: true, force: true });
}
