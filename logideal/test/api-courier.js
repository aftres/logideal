// Courier over the API: two independent machines, shared-folder mailboxes,
// no card text copied by hand. Every step goes through REST:
// pair card carries the channel, export pushes, pull/startup imports.
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApi } from '../src/api.js';
import { setCourierInbox } from '../src/courier.js';
import { escrow, openWalletHost } from '../src/index.js';

const rootA = mkdtempSync(join(tmpdir(), 'logideal-api-courier-a-'));
const rootB = mkdtempSync(join(tmpdir(), 'logideal-api-courier-b-'));
const inboxA = join(rootA, 'mailbox');
const inboxB = join(rootB, 'mailbox');
const money = join(rootA, 'secret.txt');
writeFileSync(money, 'API-COURIER-SECRET\n');

const portA = 8796;
const portB = 8795;
const apiA = startApi({ port: portA, root: rootA, opencodeProbe: async () => null });
let apiB = startApi({ port: portB, root: rootB, opencodeProbe: async () => null });
await new Promise((r) => setTimeout(r, 300));

const call = (port) => ({
  get: (p) => fetch(`http://127.0.0.1:${port}${p}`).then((r) => r.json()),
  post: (p, body) => fetch(`http://127.0.0.1:${port}${p}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}),
  }).then((r) => r.json()),
});
const A = call(portA);
const B = call(portB);

const waitFor = async (fn, label, ms = 8000) => {
  const end = Date.now() + ms;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch { /* server may still be binding after a restart */ }
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 150));
  }
};
const close = (server) => new Promise((r) => server.close(r));

try {
  const alice = await A.post('/wallets', { name: 'alice' });
  const bob = await B.post('/wallets', { name: 'bob' });

  // Each machine chooses a folder mailbox (a synced/removable directory).
  // Nothing here is Nostr; the API must stay channel-agnostic.
  setCourierInbox(rootA, { kind: 'folder', path: inboxA });
  setCourierInbox(rootB, { kind: 'folder', path: inboxB });

  const cardA = await A.get(`/peers/card?wallet=${alice.walletId}`);
  const cardB = await B.get(`/peers/card?wallet=${bob.walletId}`);
  assert.equal(cardA.transport.kind, 'folder', 'pair card names the folder channel');
  assert.equal(cardA.transport.path, inboxA, 'pair card carries the inbox path');
  assert.equal(cardB.transport.path, inboxB);
  assert.ok(cardA.transport.mailboxId && cardA.transport.mailboxId !== alice.walletId, 'transport mailbox is separate from the wallet id');

  const pair1 = await A.post('/peers', { wallet: alice.walletId, card: cardB.card });
  const pair2 = await B.post('/peers', { wallet: bob.walletId, card: cardA.card });
  assert.equal(pair1.walletId, bob.walletId, 'A recognised B');
  assert.equal(pair2.walletId, alice.walletId, 'B recognised A');
  const statusA = await A.get(`/transport/status?wallet=${alice.walletId}`);
  assert.equal(statusA.inbox.kind, 'folder');
  assert.equal(statusA.peers[0].transport.path, inboxB, 'status shows the peer channel');

  // 1. Posting a designated deal pushes the deal card to B's mailbox.
  const deal = await A.post('/deals', {
    wallet: alice.walletId,
    title: 'api courier e2e',
    filePath: money,
    faceValue: '1 test coin',
    terms: 'deliver the first line',
    designatedHero: bob.walletId,
    deadlines: {
      acceptBy: new Date(Date.now() + 3600 * 1000).toISOString(),
      deliverBy: new Date(Date.now() + 2 * 3600 * 1000).toISOString(),
      reviewSec: 3600,
      objectionSec: 3600,
      deliveryGraceSec: 86400,
      autoConfirm: false,
    },
  });
  assert.equal(deal.push.ok, true, `deal card pushed: ${JSON.stringify(deal.push)}`);
  assert.equal(deal.push.transport, 'folder');

  // 2. B restarts: startup pull must import the waiting deal, no manual paste.
  await close(apiB);
  apiB = startApi({ port: portB, root: rootB, opencodeProbe: async () => null });
  const seenByB = await waitFor(async () => {
    const list = await B.get(`/deals?wallet=${bob.walletId}`);
    return list.find((d) => d.id === deal.id) || null;
  }, 'startup pull to import the deal');
  assert.equal(seenByB.state, 'posted');
  assert.equal(seenByB.designatedHero, bob.walletId, 'designated hero sees the offer before accepting');

  // 3. Accept pushes back; A picks up the accept card (watcher or pull).
  const accepted = await B.post(`/deals/${deal.id}/accept`, { wallet: bob.walletId });
  assert.equal(accepted.state, 'accepted');
  assert.equal(accepted.push.ok, true, `accept card pushed: ${JSON.stringify(accepted.push)}`);
  const pulledAccept = await A.post('/transport/pull', { wallet: alice.walletId });
  assert.equal(pulledAccept.ok, true, 'manual pull still answers');
  await waitFor(async () => {
    const d = await A.get(`/deals/${deal.id}`);
    return d.hero === bob.walletId ? d : null;
  }, 'A knows the accepted hero');

  // 4. Export the file card: pushing is automatic and the box is sealed.
  const fileCard = await A.post(`/deals/${deal.id}/export`, { wallet: alice.walletId, kind: 'file' });
  assert.equal(fileCard.push.ok, true, `file card pushed: ${JSON.stringify(fileCard.push)}`);
  const pulledFile = await B.post('/transport/pull', { wallet: bob.walletId });
  assert.equal(pulledFile.ok, true, 'manual pull still answers');
  const heroDeal = await waitFor(async () => {
    const d = await B.get(`/deals/${deal.id}?wallet=${bob.walletId}`);
    return d.asset?.peerRef ? d : null;
  }, 'B imported the ciphertext');
  assert.ok(heroDeal.asset.peerRef, 'hero stored the ciphertext');
  const hostB = openWalletHost(rootB);
  const bobSess = hostB.resolve(bob.walletId);
  assert.throws(() => escrow.decryptToBuffer(bobSess.wallet.dir, bobSess.store.get(deal.id).asset), /authenticate|ciphertext|key/i,
    'cannot open before the verdict');

  // 5. Delivery pushes the evidence/deliver card to A.
  const delivered = await B.post(`/deals/${deal.id}/deliver`, { wallet: bob.walletId, note: 'sent' });
  assert.equal(delivered.state, 'accepted', `deliver failed: ${JSON.stringify(delivered).slice(0, 400)}`);
  assert.equal(delivered.push.ok, true, `deliver card pushed: ${JSON.stringify(delivered.push)}`);
  const pulledDeliver = await A.post('/transport/pull', { wallet: alice.walletId });
  assert.equal(pulledDeliver.ok, true, 'manual pull still answers');
  await waitFor(async () => {
    const d = await A.get(`/deals/${deal.id}`);
    return d.delivery ? d : null;
  }, 'A imported delivery');

  // 6. Settle pushes the verdict (with the key capsule); B can open the file.
  const settled = await A.post(`/deals/${deal.id}/settle`, {
    wallet: alice.walletId, adjudicator: 'manual', outcome: 'release', reason: 'delivered', party: alice.walletId,
  });
  assert.equal(settled.state, 'settled');
  assert.equal(settled.push.ok, true, `verdict card pushed: ${JSON.stringify(settled.push)}`);
  const pulledVerdict = await B.post('/transport/pull', { wallet: bob.walletId });
  assert.equal(pulledVerdict.ok, true, 'manual pull still answers');
  const afterVerdict = await waitFor(async () => {
    const d = await B.get(`/deals/${deal.id}?wallet=${bob.walletId}`);
    return d.state === 'settled' ? d : null;
  }, 'B imported the verdict');
  assert.equal(afterVerdict.state, 'settled');
  const bobAfter = openWalletHost(rootB).resolve(bob.walletId);
  const plain = escrow.decryptToBuffer(bobAfter.wallet.dir, bobAfter.store.get(deal.id).asset);
  assert.equal(plain.toString('utf8').split(/\r?\n/)[0], 'API-COURIER-SECRET', 'hero opened the exact bytes');

  // 7. Hero confirms: push back, both sides compute the same recordHash.
  const confirmed = await B.post(`/deals/${deal.id}/confirm`, { wallet: bob.walletId });
  assert.equal(confirmed.push.ok, true, `confirm card pushed: ${JSON.stringify(confirmed.push)}`);
  const pulledConfirm = await A.post('/transport/pull', { wallet: alice.walletId });
  assert.equal(pulledConfirm.ok, true, 'manual pull still answers');
  const finalA = await waitFor(async () => {
    const d = await A.get(`/deals/${deal.id}`);
    return d.record?.real === true ? d : null;
  }, 'A imported confirmation');
  const finalB = await B.get(`/deals/${deal.id}?wallet=${bob.walletId}`);
  assert.equal(finalA.recordHash, finalB.recordHash, 'both machines agree on recordHash');
  assert.equal(finalA.record.real, true, 'both confirmations make the record real');

  // No manual card text was ever passed in this test: only wallet ids and REST.
  console.log('api courier e2e OK', finalA.recordHash);
} finally {
  await close(apiA);
  try { await close(apiB); } catch { /* already closed and not restarted? */ }
  rmSync(rootA, { recursive: true, force: true });
  rmSync(rootB, { recursive: true, force: true });
}
