// v0.2.6 task code end-to-end (offline):
//  - logideal-task:v1: bundles the poster pair card + deal id; same card/signature rules
//  - POST /deals/:id/task-code arms the deal per wallet
//  - POST /tasks/import or /deals/import auto-aligns the designated hero wallet even when
//    it is not the machine's default wallet, pairs once, auto-returns our card, and waits
//    for the poster's software to push the signed deal card
//  - same-machine multi-wallet: a later deal for another local hero aligns to that wallet
//  - ld.mjs post prints the combined task code; ld.mjs task consumes it (and can accept)
//  - UI QR encoder actually encodes the combined task code
import { strict as assert } from 'node:assert';
import { mkdtempSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startApi } from '../src/api.js';
import { setCourierInbox, courierInvite, ensureCourier } from '../src/courier.js';
import { openWalletHost } from '../src/wallet.js';
import { readArmed } from '../src/tasks.js';
import { encodePairToken, makePairCard } from '../src/index.js';
import {
  decodeTaskInput, isTaskToken, TASK_TOKEN_PREFIX,
} from '../src/paircode.js';
import '../ui/qr.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const roots = [];
const mkRoot = (tag) => { const r = mkdtempSync(join(tmpdir(), `logideal-task-${tag}-`)); roots.push(r); return r; };
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const ld = join(repo, '.opencode', 'skills', 'logideal-deal', 'scripts', 'ld.mjs');

const start = async (root) => {
  const server = startApi({ port: 0, root, opencodeProbe: async () => null });
  await new Promise((res, rej) => {
    server.once('listening', res);
    server.once('error', rej);
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const parse = async (r) => {
    const j = await r.json();
    if (!r.ok) throw new Error(`HTTP ${r.status}: ${j?.error ?? JSON.stringify(j)}`);
    return j;
  };
  return {
    server, base,
    get: (p) => fetch(base + p).then(parse),
    post: (p, body) => fetch(base + p, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}),
    }).then(parse),
    rawPost: (p, body) => fetch(base + p, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}),
    }),
  };
};
const close = (server) => new Promise((r) => server.close(() => r()));
const runLd = (args, env) => new Promise((resolvePromise, reject) => {
  const child = spawn(process.execPath, [ld, ...args], { env });
  let out = ''; let err = '';
  child.stdout.on('data', (c) => { out += c; });
  child.stderr.on('data', (c) => { err += c; });
  child.on('error', reject);
  child.on('close', (code) => {
    const line = out.trim().split(/\r?\n/).filter(Boolean).pop() || '{}';
    try { resolvePromise(JSON.parse(line)); } catch { reject(new Error(`ld.mjs output not JSON (code ${code}): ${line}\n${err}`)); }
  });
});
const cleanEnv = () => {
  const env = { ...process.env };
  for (const k of ['LD_BASE', 'LD_WALLET', 'LD_STATE', 'LOGIDEAL_APP', 'LOGIDEAL_DATA']) delete env[k];
  return env;
};

try {
  // ===== 1. Token round-trip + real QR capacity =====
  {
    const root = mkRoot('qr');
    const host = openWalletHost(root);
    const client = host.ensureDefault().wallet;
    const other = host.create('bob').wallet;
    const a = await start(root);
    try {
      // Pair-card token stays unchanged; combined task code embeds the signed pair card.
      ensureCourier(root);
      const pairCard = makePairCard(client, { transport: courierInvite(root) });
      assert.equal(pairCard.type, 'pair-card');
      assert.ok(encodePairToken(JSON.stringify(pairCard)).startsWith('logideal-pair:v1:'));
      const file = join(root, 'asset.txt');
      writeFileSync(file, 'task token test\n');
      const deal = await a.post('/deals', {
        wallet: client.walletId, title: 'token roundtrip', terms: 'deliver', filePath: file, faceValue: '1 unit', designatedHero: other.walletId,
      });
      const tc = await a.post(`/deals/${deal.id}/task-code`, { wallet: client.walletId });
      assert.ok(tc.code.startsWith(TASK_TOKEN_PREFIX), 'combined task code prefix');
      assert.equal(isTaskToken(tc.code), true);
      assert.ok(tc.code.length < 1500, `task code stays a compact one-liner (${tc.code.length} chars)`);
      const decoded = decodeTaskInput(tc.code);
      assert.equal(decoded.dealId, deal.id);
      assert.equal(decoded.hero, other.walletId);
      assert.equal(decoded.client, client.walletId);
      assert.equal(decoded.card.type, 'pair-card');
      assert.equal(decoded.card.payload.walletId, client.walletId);
      assert.equal(decoded.card.type, 'pair-card');
      const qr = globalThis.LogiQR.encode(tc.code, 'L');
      assert.ok(qr.version >= 1 && qr.version <= 40);
      assert.equal(qr.size, qr.version * 4 + 17);
      assert.equal(qr.modules.length, qr.size);
      const same = globalThis.LogiQR.encode(tc.code, 'L');
      assert.deepEqual(same.modules, qr.modules, 'QR encoding deterministic');
      const qrRes = await fetch(`${a.base}/ui/qr.js`);
      assert.equal(qrRes.status, 200);
      assert.match(qrRes.headers.get('content-type') || '', /javascript/i);
      assert.match(await qrRes.text(), /LogiQR/, 'UI serves the real QR encoder');
      const ui = await (await fetch(`${a.base}/`)).text();
      assert.match(ui, /\/ui\/qr\.js/, 'UI loads qr.js');
      assert.match(ui, /\/tasks\/import/, 'UI uses combined task import');
      assert.match(ui, /BarcodeDetector/, 'UI scan uses browser BarcodeDetector when available');
    } finally {
      await close(a.server);
    }
  }

  // ===== 2. Cross-machine folder mailboxes: one paste pairs + auto-delivers to designated hero =====
  {
    const rootA = mkRoot('cross-a');
    const rootB = mkRoot('cross-b');
    const inboxA = join(rootA, 'mailbox');
    const inboxB = join(rootB, 'mailbox');
    setCourierInbox(rootA, { kind: 'folder', path: inboxA });
    setCourierInbox(rootB, { kind: 'folder', path: inboxB });
    const A = await start(rootA);
    const B = await start(rootB);
    try {
      const alice = (await A.get('/wallets'))[0];
      const bob = await B.post('/wallets', { name: 'bob' });
      const carol = await B.post('/wallets', { name: 'carol' });
      await B.post(`/wallets/${carol.walletId}/default`, {});
      assert.equal((await B.get('/wallets')).find((w) => w.default).walletId, carol.walletId, 'default is carol');

      const file = join(rootA, 'money.txt');
      writeFileSync(file, 'cross-machine task-code secret\n');
      const deal = await A.post('/deals', {
        wallet: alice.walletId, title: 'cross task', terms: 'deliver it', filePath: file,
        faceValue: '1 unit', designatedHero: bob.walletId,
      });
      assert.equal(deal.id.startsWith('deal_'), true);
      const tc = await A.post(`/deals/${deal.id}/task-code`, { wallet: alice.walletId });
      assert.ok(tc.code.startsWith(TASK_TOKEN_PREFIX));
      assert.equal(tc.hero, bob.walletId);
      const aliceSessionA = openWalletHost(rootA).resolve(alice.walletId);
      assert.equal(readArmed(aliceSessionA.wallet).deals[deal.id].deliveredTo, null, 'deal armed after task-code');

      // Hero pastes the one code, no wallet specified: picks bob (token hero) even though
      // carol is the default wallet, pairs, returns its card, and waits for the deal card.
      const imported = await B.post('/tasks/import', { code: tc.code, waitSec: 15 });
      assert.equal(imported.ok, true);
      assert.equal(imported.wallet, bob.walletId, 'auto-aligned to designated hero wallet, not default');
      assert.equal(imported.peer.walletId, alice.walletId);
      assert.equal(imported.returned.ok, true, `pair card auto-returned: ${JSON.stringify(imported.returned)}`);
      assert.equal(imported.delivered, true, 'poster software auto-pushed the deal card');
      assert.equal(imported.deal.id, deal.id);
      assert.equal(imported.deal.state, 'posted');
      assert.equal(imported.deal.wallet, bob.walletId);
      assert.equal(imported.deal.hero, null);
      const hostB = openWalletHost(rootB);
      assert.equal(hostB.resolve(bob.walletId).store.get(deal.id).id, deal.id, 'hero store holds the deal');
      assert.throws(() => hostB.resolve(carol.walletId).store.get(deal.id), /deal not found/i, 'unrelated wallet stayed untouched');

      const armedA = readArmed(openWalletHost(rootA).resolve(alice.walletId).wallet).deals[deal.id];
      assert.equal(armedA.deliveredTo, bob.walletId, 'armed record marked delivered to the paired hero');
      assert.ok(armedA.deliveredAt);

      // Repeat paste is idempotent: no duplicate delivery, same armed timestamp.
      await sleep(250);
      const again = await B.post('/tasks/import', { code: tc.code, waitSec: 0 });
      assert.equal(again.ok, true);
      assert.equal(again.wallet, bob.walletId);
      assert.equal(again.delivered, true);
      await sleep(400);
      const armedAgain = readArmed(openWalletHost(rootA).resolve(alice.walletId).wallet).deals[deal.id];
      assert.equal(armedAgain.deliveredAt, armedA.deliveredAt, 'repeat paste does not re-deliver the armed deal');
    } finally {
      await close(A.server);
      await close(B.server);
    }
  }

  // ===== 3. Same machine, multiple wallets: each deal aligns to its own hero wallet =====
  {
    const root = mkRoot('local');
    const api = await start(root);
    try {
      const alice = (await api.get('/wallets'))[0];
      const bob = await api.post('/wallets', { name: 'bob' });
      const carol = await api.post('/wallets', { name: 'carol' });
      const file = join(root, 'local.txt');
      writeFileSync(file, 'same-machine secret\n');
      const post = (hero, title) => api.post('/deals', {
        wallet: alice.walletId, title, terms: 'deliver', filePath: file, faceValue: '1 unit', designatedHero: hero.walletId,
      });
      const deal1 = await post(bob, 'first for bob');
      const code1 = await api.post(`/deals/${deal1.id}/task-code`, { wallet: alice.walletId });
      const r1 = await api.post('/deals/import', { card: code1.code, waitSec: 0 });
      assert.equal(r1.ok, true);
      assert.equal(r1.wallet, bob.walletId, 'first deal auto-aligned to bob (not default poster alice)');
      assert.equal(r1.delivered, true);
      assert.equal(r1.deal.id, deal1.id);
      assert.equal(r1.deal.wallet, bob.walletId);

      const deal2 = await post(carol, 'second for carol');
      const code2 = await api.post(`/deals/${deal2.id}/task-code`, { wallet: alice.walletId });
      const r2 = await api.post('/tasks/import', { code: code2.code, waitSec: 0 });
      assert.equal(r2.ok, true);
      assert.equal(r2.wallet, carol.walletId, 'next deal auto-aligned to carol');
      assert.equal(r2.delivered, true);
      assert.equal(r2.deal.id, deal2.id);
      assert.equal(r2.deal.wallet, carol.walletId);

      // Same-machine accept must also deliver the encrypted file-card automatically.
      const acc1 = await api.post(`/deals/${deal1.id}/accept`, { wallet: bob.walletId });
      assert.equal(acc1.state, 'accepted');
      const host = openWalletHost(root);
      assert.ok(host.resolve(bob.walletId).store.get(deal1.id).asset?.peerRef, 'bob received the ciphertext automatically on accept');
      assert.equal(host.resolve(carol.walletId).store.get(deal2.id).asset?.peerRef, undefined, 'carol deal was not accepted yet');
      assert.equal(host.resolve(bob.walletId).store.get(deal1.id).id, deal1.id);
      assert.throws(() => host.resolve(bob.walletId).store.get(deal2.id), /deal not found/i);
      assert.equal(host.resolve(carol.walletId).store.get(deal2.id).id, deal2.id);
      assert.throws(() => host.resolve(carol.walletId).store.get(deal1.id), /deal not found/i);
    } finally {
      await close(api.server);
    }
  }

  // ===== 4. Single-wallet machine refuses to pair the poster wallet with itself =====
  {
    const root = mkRoot('self');
    const api = await start(root);
    try {
      const alice = (await api.get('/wallets'))[0];
      const file = join(root, 'own.txt');
      writeFileSync(file, 'own secret\n');
      const deal = await api.post('/deals', {
        wallet: alice.walletId, title: 'own deal', terms: 'deliver', filePath: file, faceValue: '1 unit',
      });
      const tc = await api.post(`/deals/${deal.id}/task-code`, { wallet: alice.walletId });
      const res = await api.rawPost('/tasks/import', { code: tc.code, waitSec: 0 });
      assert.equal(res.status, 400, 'client wallet cannot redeem its own task code');
      const j = await res.json();
      assert.match(j.error, /client wallet/i);
    } finally {
      await close(api.server);
    }
  }

  // ===== 5. ld.mjs: post prints combined code, task consumes it and auto-accepts =====
  // The released zip contains only logideal/ (no skill directory); the repo and
  // public copy include .opencode/skills/logideal-deal, so there these run too.
  if (existsSync(ld)) {
  {
    const root = mkRoot('ld');
    const api = await start(root);
    try {
      const alice = (await api.get('/wallets'))[0];
      const bob = await api.post('/wallets', { name: 'bob' });
      const env = { ...cleanEnv(), LD_BASE: api.base, LD_STATE: join(root, 'ld.json') };
      const posted = await runLd([
        'post', '--title', 'ld task', '--terms', 'deliver', '--content', 'hello', '--filename', 'note.txt',
      ], env);
      assert.equal(posted.ok, true, JSON.stringify(posted));
      assert.ok(posted.dealId);
      assert.ok(posted.code, 'post returns combined task code by default');
      assert.ok(posted.code.startsWith(TASK_TOKEN_PREFIX), 'post code is a combined task code');
      assert.equal(posted.taskCode.code, posted.code);
      assert.equal(posted.deal.deadlines.reviewSec, 0, 'v0.2.8: ld.mjs post defaults to immediate release');
      assert.equal(posted.deal.deadlines.autoConfirm, true, 'v0.2.8: ld.mjs post enables autoConfirm by default');
      const customPosted = await runLd([
        'post', '--title', 'ld custom', '--terms', 'deliver', '--content', 'custom', '--filename', 'custom.txt',
        '--review', '3600', '--no-task',
      ], env);
      assert.equal(customPosted.ok, true, JSON.stringify(customPosted));
      assert.equal(customPosted.deal.deadlines.reviewSec, 3600, 'v0.2.8: ld.mjs --review sets a custom confirmation window');
      const manualPosted = await runLd([
        'post', '--title', 'ld manual', '--terms', 'deliver', '--content', 'manual', '--filename', 'manual.txt',
        '--no-auto-confirm', '--no-task',
      ], env);
      assert.equal(manualPosted.ok, true, JSON.stringify(manualPosted));
      assert.equal(manualPosted.deal.deadlines.reviewSec, 0, 'v0.2.8: manual-confirm post still defaults reviewSec=0');
      assert.equal(manualPosted.deal.deadlines.autoConfirm, false, 'v0.2.8: ld.mjs --no-auto-confirm disables auto release');
      const took = await runLd(['task', posted.code, '--wait-sec', '5', '--accept'], env);
      assert.equal(took.ok, true, JSON.stringify(took));
      assert.equal(took.dealId, posted.dealId);
      assert.equal(took.wallet, bob.walletId, 'ld.mjs task auto-picks the non-poster wallet');
      assert.equal(took.delivered, true, 'ld.mjs task waits until the deal card arrives');
      assert.equal(took.accepted?.state, 'accepted', '--accept takes the deal after delivery');
      const heroCopy = openWalletHost(root).resolve(bob.walletId).store.get(posted.dealId);
      assert.equal(heroCopy.state, 'accepted');
      assert.equal(heroCopy.hero, bob.walletId);
    } finally {
      await close(api.server);
    }
  }
  console.log('task-code e2e OK (token / QR / cross-machine auto-align / repeated paste / same-machine multi-wallet / ld.mjs)');
  } else {
  console.log('task-code e2e OK (token / QR / cross-machine auto-align / repeated paste / same-machine multi-wallet); ld.mjs checks skipped (skill script not present)');
  }
} finally {
  for (const r of roots) { try { rmSync(r, { recursive: true, force: true }); } catch { /* best effort */ } }
}
