// Courier v1 end-to-end test over the folder transport (no network).
// Two separate roots, two wallets, two couriers, two inbound folders.
// Cards are sealed into outer boxes and moved only through those folders.
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, postQuest, acceptQuest, submitEvidence, settleQuest, createWallet,
  makePairCard, addPeerFromCard, readPeers,
  makeDealCard, makeAcceptCard, makeFileCard, makeEvidenceCard, makeVerdictCard, makeConfirmCard,
  createDealFileKey, escrow,
} from '../src/index.js';
import {
  ensureCourier, courierInvite, inviteLine, pushCardToPeer, pullCards, courierStatus,
} from '../src/courier.js';
import { folderChannel } from '../src/transports.js';

const rootA = mkdtempSync(join(tmpdir(), 'logideal-courier-a-'));
const rootB = mkdtempSync(join(tmpdir(), 'logideal-courier-b-'));
const inboxA = join(rootA, 'inbox');
const inboxB = join(rootB, 'inbox');

const pull = (root, wallet, store, inbox) => pullCards({
  root, wallet, store, channels: [folderChannel(inbox)],
});
const last = (r) => r.imported[r.imported.length - 1];

try {
  const alice = createWallet(rootA, 'alice');
  const bob = createWallet(rootB, 'bob');
  const storeA = new DealStore(alice.dir);
  const storeB = new DealStore(bob.dir);
  const money = join(rootA, 'money.txt');
  writeFileSync(money, 'COURIER-E2E-SECRET\n');

  // ===== 1. Pair cards carry the channel; no invite code is copied twice =====
  const ca = ensureCourier(rootA);
  const cb = ensureCourier(rootB);
  assert.equal(ca.identity.mailboxId, courierInvite(rootA).mailboxId, 'invite and app share one identity');
  const ta = { v: 1, kind: 'folder', path: inboxA, pub: ca.identity.pub, mailboxId: ca.identity.mailboxId };
  const tb = { v: 1, kind: 'folder', path: inboxB, pub: cb.identity.pub, mailboxId: cb.identity.mailboxId };
  addPeerFromCard(alice, makePairCard(bob, { transport: tb }));
  addPeerFromCard(bob, makePairCard(alice, { transport: ta }));
  assert.equal(readPeers(alice)[bob.walletId].transport.path, inboxB, 'A learned B inbound folder');
  assert.equal(readPeers(bob)[alice.walletId].transport.path, inboxA, 'B learned A inbound folder');
  assert.match(inviteLine(courierInvite(rootA)), /^logideal-nostr:/, 'invite line still uses the old readable prefix');
  assert.equal(courierStatus(rootA, alice).peers.length, 1, 'status lists peers');

  // A pair card without a channel is still valid, but sending needs a new card.
  const carol = createWallet(rootA, 'carol');
  addPeerFromCard(carol, makePairCard(bob));
  await assert.rejects(() => pushCardToPeer({ root: rootA, wallet: carol, to: bob.walletId, card: makePairCard(carol) }),
    /no channel/, 'old pair card cannot be pushed to until it is re-exported');

  // ===== 2. Deal card: export pushes, startup pull imports =====
  const deal = await postQuest(storeA, {
    client: alice.walletId,
    title: 'courier e2e',
    terms: 'deliver the first line',
    faceValue: '1 picture coin',
    filePath: money,
    designatedHero: bob.walletId,
    signer: alice,
  });
  const pushedDeal = await pushCardToPeer({ root: rootA, wallet: alice, to: bob.walletId, card: makeDealCard(alice, deal) });
  assert.equal(pushedDeal.ok, true);
  const gotDeal = await pull(rootB, bob, storeB, inboxB);
  assert.equal(gotDeal.errors.length, 0, `no import errors: ${JSON.stringify(gotDeal.errors)}`);
  assert.equal(last(gotDeal).type, 'deal-card');
  assert.equal(storeB.get(deal.id).state, 'posted');

  // ===== 3. Accept card =====
  const fileKeyPub = createDealFileKey(bob, deal.id);
  acceptQuest(storeB, deal.id, bob.walletId, { signer: bob, fileKeyPub });
  await pushCardToPeer({ root: rootB, wallet: bob, to: alice.walletId, card: makeAcceptCard(bob, storeB.get(deal.id)) });
  const gotAccept = await pull(rootA, alice, storeA, inboxA);
  assert.equal(last(gotAccept).type, 'accept-card');
  assert.equal(storeA.get(deal.id).hero, bob.walletId);

  // ===== 4. File card (ciphertext) =====
  await pushCardToPeer({ root: rootA, wallet: alice, to: bob.walletId, card: makeFileCard(alice, storeA.get(deal.id)) });
  const gotFile = await pull(rootB, bob, storeB, inboxB);
  assert.equal(last(gotFile).type, 'file-card');
  assert.ok(storeB.get(deal.id).asset.peerRef, 'hero stored the ciphertext');
  assert.throws(() => escrow.decryptToBuffer(bob.dir, storeB.get(deal.id).asset), /authenticate|ciphertext|key/i, 'cannot open before verdict');

  // ===== 5. Evidence card =====
  submitEvidence(storeB, deal.id, bob.walletId, 'delivered', { signer: bob });
  await pushCardToPeer({ root: rootB, wallet: bob, to: alice.walletId, card: makeEvidenceCard(bob, storeB.get(deal.id), 'delivered') });
  const gotEvidence = await pull(rootA, alice, storeA, inboxA);
  assert.equal(last(gotEvidence).type, 'evidence-card');
  assert.equal(storeA.get(deal.id).state, 'accepted', 'importing evidence never settles by itself');

  // ===== 6. Verdict card + confirm card: both sides agree on recordHash =====
  await settleQuest(storeA, deal.id, 'manual', {
    party: alice.walletId, outcome: 'release', reason: 'delivered', signers: {},
  });
  await pushCardToPeer({ root: rootA, wallet: alice, to: bob.walletId, card: makeVerdictCard(alice, storeA.get(deal.id)) });
  const gotVerdict = await pull(rootB, bob, storeB, inboxB);
  assert.equal(last(gotVerdict).type, 'verdict-card');
  const heroDeal = storeB.get(deal.id);
  assert.equal(heroDeal.state, 'settled');
  const plain = escrow.decryptToBuffer(bob.dir, heroDeal.asset);
  assert.equal(plain.toString('utf8').split(/\r?\n/)[0], 'COURIER-E2E-SECRET');

  await pushCardToPeer({ root: rootB, wallet: bob, to: alice.walletId, card: makeConfirmCard(bob, storeB.get(deal.id)) });
  const gotConfirm = await pull(rootA, alice, storeA, inboxA);
  assert.equal(last(gotConfirm).type, 'confirm-card');
  const finalA = storeA.get(deal.id);
  const finalB = storeB.get(deal.id);
  assert.equal(finalA.recordHash, finalB.recordHash, 'both sides compute the same recordHash');
  assert.equal(finalA.record.real, true, 'both confirmations make the record real');

  // Idempotent replay: the same box is not imported twice.
  const again = await pull(rootA, alice, storeA, inboxA);
  assert.equal(again.imported.length, 0, 'seen cards are ignored on the next pull');

  console.log('courier e2e OK', finalA.recordHash);
} finally {
  rmSync(rootA, { recursive: true, force: true });
  rmSync(rootB, { recursive: true, force: true });
}
