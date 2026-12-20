// T16.10 end-to-end (offline):
//  - /peers/card returns a one-line pair token; /peers accepts it
//  - /transport/configure stores explicit relays; inboxOf honors saved relays
//  - publishEvent firstOk returns on the first healthy relay, not a dead one
//  - ld.mjs init starts the API, saves state without secrets, and is idempotent
//  - ld.mjs pair accepts a token and auto-returns the local card
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { createServer as createNetServer } from 'node:net';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { spawnSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startApi } from '../src/api.js';
import {
  ensureCourier, courierInvite, courierStatus, setCourierInbox, loadCourier,
} from '../src/courier.js';
import { createWallet, makePairCard } from '../src/index.js';
import { publishEvent } from '../src/nostr/relay.js';
import { encodePairToken, PAIR_TOKEN_PREFIX } from '../src/paircode.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const appDir = join(repo, 'logideal');
const ld = join(repo, '.opencode', 'skills', 'logideal-deal', 'scripts', 'ld.mjs');
const roots = [];
const mkRoot = (tag) => { const r = mkdtempSync(join(tmpdir(), `logideal-pair-${tag}-`)); roots.push(r); return r; };
const cleanEnv = () => {
  const env = { ...process.env };
  for (const k of ['LD_BASE', 'LD_WALLET', 'LD_STATE', 'LOGIDEAL_APP', 'LOGIDEAL_DATA']) delete env[k];
  return env;
};
const freePort = () => new Promise((res, rej) => {
  const srv = createNetServer();
  srv.once('error', rej);
  srv.listen(0, '127.0.0.1', () => { const p = srv.address().port; srv.close(() => res(p)); });
});
const runLd = (args, env) => {
  const r = spawnSync(process.execPath, [ld, ...args], { env, encoding: 'utf8', timeout: 30000 });
  const line = (r.stdout || '').trim().split(/\r?\n/).filter(Boolean).pop() || '{}';
  let json;
  try { json = JSON.parse(line); } catch { throw new Error(`ld.mjs output not JSON: ${line}\n${r.stderr}`); }
  if (!json.ok && !('error' in json) && !('wallets' in json) && !('name' in json)) {
    throw new Error(`ld.mjs produced no result (status=${r.status}): stdout=${r.stdout} stderr=${r.stderr}`);
  }
  return json;
};
// Used when the API under test runs inside this process (spawnSync would block it).
const runLdAsync = (args, env) => new Promise((resolve, reject) => {
  const child = spawn(process.execPath, [ld, ...args], { env });
  let out = ''; let err = '';
  child.stdout.on('data', (c) => { out += c; });
  child.stderr.on('data', (c) => { err += c; });
  child.on('error', reject);
  child.on('close', (code) => {
    const line = out.trim().split(/\r?\n/).filter(Boolean).pop() || '{}';
    try { resolve(JSON.parse(line)); } catch { reject(new Error(`ld.mjs async output not JSON (code ${code}): ${line}\n${err}`)); }
  });
});
const waitFor = async (fn, label, ms = 8000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn().catch(() => null);
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}`);
    await sleep(50);
  }
};

// Tiny WebSocket mock relay: accepts EVENT and answers OK.
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function makeRelay() {
  const seen = [];
  const sockets = new Set();
  const send = (sock, obj) => {
    const p = Buffer.from(JSON.stringify(obj), 'utf8');
    const h = p.length < 126 ? Buffer.from([0x81, p.length])
      : Buffer.from([0x81, 126, p.length >> 8, p.length & 255]);
    try { sock.write(Buffer.concat([h, p])); } catch { /* ignore */ }
  };
  const srv = createServer((q, s) => { s.writeHead(426); s.end(); });
  srv.on('upgrade', (req, socket) => {
    const accept = createHash('sha1').update(req.headers['sec-websocket-key'] + GUID).digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
    sockets.add(socket);
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (buf.length < 2) return;
        let len = buf[1] & 0x7f; let off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        const masked = (buf[1] & 0x80) !== 0; let mk = null;
        if (masked) { if (buf.length < off + 4) return; mk = buf.subarray(off, off + 4); off += 4; }
        if (buf.length < off + len) return;
        const payload = Buffer.from(buf.subarray(off, off + len));
        buf = buf.subarray(off + len);
        if (mk) for (let i = 0; i < payload.length; i += 1) payload[i] ^= mk[i % 4];
        if ((buf[0] & 0x0f) === 8) { try { socket.end(); } catch {} }
        let msg; try { msg = JSON.parse(payload.toString('utf8')); } catch { continue; }
        if (Array.isArray(msg) && msg[0] === 'EVENT') {
          seen.push(msg[1]);
          send(socket, ['OK', msg[1].id, true, '']);
        }
      }
    });
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => sockets.delete(socket));
  });
  return {
    seen,
    listen: () => new Promise((res) => srv.listen(0, '127.0.0.1', () => res(srv.address().port))),
    close: () => new Promise((res) => { for (const s of sockets) { try { s.destroy(); } catch {} } srv.close(() => res()); }),
  };
}

try {
  // ===== 1. API: pair token + configure + saved inbox relays =====
  {
    const rootA = mkRoot('api-a');
    const rootB = mkRoot('api-b');
    const server = startApi({ port: 0, root: rootA, opencodeProbe: async () => null });
    await new Promise((res) => server.once('listening', res));
    const base = `http://127.0.0.1:${server.address().port}`;
    const call = async (method, p, body) => {
      const r = await fetch(base + p, {
        method, headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined,
      });
      const j = await r.json();
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${JSON.stringify(j)}`);
      return j;
    };
    try {
      const alice = await call('POST', '/wallets', { name: 'alice' });
      const bob = createWallet(rootB, 'bob');
      ensureCourier(rootB);
      const bobCard = makePairCard(bob, { transport: courierInvite(rootB) });
      const bobToken = encodePairToken(JSON.stringify(bobCard));

      // Explicit relays configure works offline on a nostr inbox.
      setCourierInbox(rootA, { kind: 'nostr', relays: ['wss://dead.invalid'] });
      const cfg = await call('POST', '/transport/configure', {
        wallet: alice.walletId, relays: ['wss://relay.one.example', 'wss://relay.two.example'],
      });
      assert.deepEqual(cfg.relays, ['wss://relay.one.example', 'wss://relay.two.example']);
      assert.deepEqual(cfg.inbox.relays, ['wss://relay.one.example', 'wss://relay.two.example']);
      // inboxOf honors the saved nostr inbox relays, not only the top-level list.
      assert.deepEqual(courierStatus(rootA).inbox.relays, ['wss://relay.one.example', 'wss://relay.two.example']);

      const own = await call('GET', `/peers/card?wallet=${alice.walletId}`);
      assert.equal(own.pair.startsWith(PAIR_TOKEN_PREFIX), true, 'card response includes one-line token');
      assert.ok(own.card && own.invite, 'legacy fields kept');
      const tok = await call('POST', '/peers', { wallet: alice.walletId, card: bobToken });
      assert.equal(tok.walletId, bob.walletId, 'POST /peers accepts token');
      assert.equal(tok.isNew, true);
      const again = await call('POST', '/peers', { wallet: alice.walletId, card: bobToken });
      assert.equal(again.isNew, false, 'repeat import is idempotent');

      // /deals/import also accepts token input (type pair-card).
      const imp = await call('POST', '/deals/import', { wallet: alice.walletId, card: bobToken });
      assert.equal(imp.ok, true);
    } finally {
      await new Promise((res) => server.close(res));
    }
  }

  // ===== 2. firstOk: fast relay wins even when another relay is dead =====
  {
    const relay = makeRelay();
    const port = await relay.listen();
    try {
      const dead = createNetServer();
      const deadPort = await new Promise((res) => { dead.listen(0, '127.0.0.1', () => res(dead.address().port)); });
      await new Promise((res) => dead.close(res)); // now nothing listens there: connect fails fast
      const event = { id: 'a'.repeat(64), pubkey: 'b'.repeat(64), created_at: 1, kind: 1, tags: [], content: 'x', sig: 'c'.repeat(128) };
      const relays = [`ws://127.0.0.1:${port}`, `ws://127.0.0.1:${deadPort}`];

      const t0 = Date.now();
      const fast = await publishEvent(event, relays, { firstOk: true, timeoutMs: 4000 });
      const ms = Date.now() - t0;
      assert.equal(fast.ok, true);
      assert.ok(ms < 1500, `firstOk should not wait for the dead relay (took ${ms} ms)`);
      assert.equal(relay.seen.length, 1, 'event reached the healthy relay');

      // Default mode still reports every relay result (old behavior).
      const all = await publishEvent(event, relays, { timeoutMs: 1000 });
      assert.equal(all.ok, true);
      assert.equal(all.results.length, 2);
      assert.equal(all.results.some((r) => !r.ok), true);
    } finally {
      await relay.close();
    }
  }

  // ===== 3. ld.mjs init (detached API) + pair-card + idempotent reuse =====
  // The released zip contains only logideal/ (no skill directory); the repo and
  // public copy include .opencode/skills/logideal-deal, so there these run too.
  if (existsSync(ld)) {
  {
    const root = mkRoot('init');
    const statePath = join(root, 'ld.json');
    const dataDir = join(root, 'data');
    const env = { ...cleanEnv(), LD_STATE: statePath };
    const port = await freePort();
    let first = null;
    try {
      first = runLd(['init', '--app', appDir, '--data', dataDir, '--port', String(port), '--no-probe'], env);
      assert.equal(first.ok, true, `init ok: ${JSON.stringify(first)}`);
      assert.equal(first.port, port);
      assert.equal(first.reused, false);
      assert.equal(first.appDir, appDir);
      assert.equal(first.dataDir, dataDir);
      assert.ok(first.walletId, 'default wallet created');
      assert.equal(existsSync(join(dataDir, 'logideal.log')), true, 'child log exists');
      assert.equal(existsSync(statePath), true, 'state saved');
      const state = JSON.parse(readFileSync(statePath, 'utf8'));
      assert.deepEqual(Object.keys(state).sort(), ['appDir', 'base', 'dataDir', 'pid', 'port', 'startedAt']);
      const stateRaw = readFileSync(statePath, 'utf8');
      assert.ok(!/private|secret|seed|PRIVATE KEY/i.test(stateRaw), 'state file stores no secrets');

      const health = await fetch(`${first.base}/health`).then((r) => r.json());
      assert.equal(health.name, 'logideal');

      // Commands now find the saved base without --base.
      const card = runLd(['pair-card'], env);
      assert.equal(card.ok, true, `pair-card: ${JSON.stringify(card)}`);
      assert.ok(String(card.pair || '').startsWith(PAIR_TOKEN_PREFIX), 'pair-card exposes token');
      assert.ok(card.card, 'legacy card still returned');

      const second = runLd(['init', '--app', appDir, '--data', dataDir, '--port', String(port), '--no-probe'], env);
      assert.equal(second.ok, true);
      assert.equal(second.reused, true, 'second init reuses the running API');
      assert.equal(second.port, port);
      assert.equal(second.walletId, first.walletId);

      const st = runLd(['status'], env);
      assert.equal(st.ok, true);
      assert.ok(st.watch, 'status includes watch summary');
    } finally {
      if (first) {
        try {
          const state = JSON.parse(readFileSync(statePath, 'utf8'));
          if (state.pid) process.kill(state.pid);
        } catch { /* already gone */ }
        await sleep(300);
      }
    }
  }

  // ===== 4. ld.mjs pair accepts a token and auto-returns the local card =====
  {
    const rootA = mkRoot('ld-a');
    const rootB = mkRoot('ld-b');
    const inboxA = join(rootA, 'mailbox');
    const inboxB = join(rootB, 'mailbox');
    const server = startApi({ port: 0, root: rootA, opencodeProbe: async () => null });
    await new Promise((res) => server.once('listening', res));
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      const alice = createWallet(rootA, 'alice');
      writeFileSync(join(rootA, 'x'), 'x');
      const bob = createWallet(rootB, 'bob');
      ensureCourier(rootA);
      ensureCourier(rootB);
      setCourierInbox(rootA, { kind: 'folder', path: inboxA });
      setCourierInbox(rootB, { kind: 'folder', path: inboxB });
      const tb = courierInvite(rootB);
      const tokenB = encodePairToken(JSON.stringify(makePairCard(bob, { transport: tb })));
      const env = { ...cleanEnv(), LD_BASE: base };
      const paired = await runLdAsync(['pair', tokenB, '--wallet', alice.walletId], env);
      assert.equal(paired.ok, true, `pair ok: ${JSON.stringify(paired)}`);
      assert.equal(paired.isNew, true);
      assert.equal(paired.walletId, bob.walletId);
      assert.equal(paired.returned?.ok, true, `auto-return pushed: ${JSON.stringify(paired.returned)}`);
      const files = await waitFor(async () => {
        const { readdirSync } = await import('node:fs');
        return readdirSync(inboxB).length > 0 ? readdirSync(inboxB) : null;
      }, 'returned card box in B inbox');
      assert.ok(files.length >= 1, 'B mailbox has a returned card box');
    } finally {
      await new Promise((res) => server.close(res));
    }
  }
  } else {
    console.log('pair-flow: skill script not present; skipped ld.mjs init/pair checks');
  }

  console.log('pair e2e OK (token / configure / firstOk / init / pair)');
} finally {
  for (const r of roots) { try { rmSync(r, { recursive: true, force: true }); } catch { /* ignore */ } }
}
