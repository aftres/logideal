// T16.9 watch e2e: persistent receive (folder fs.watch + Nostr subscription),
// millisecond-ish delivery, offline catch-up, reconnect, and polling fallback.
// Fully offline: the Nostr relay here is a tiny in-test WebSocket mock.
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { startApi } from '../src/api.js';
import { setCourierInbox, setCourierRelays } from '../src/courier.js';
import { registerTransport, watchBoxes } from '../src/transports.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const startServer = async (root) => {
  const server = startApi({ port: 0, root, opencodeProbe: async () => null });
  await new Promise((res, rej) => {
    server.once('listening', res);
    server.once('error', rej);
  });
  const port = server.address().port;
  return { server, port, base: `http://127.0.0.1:${port}` };
};
const closeServer = (server) => new Promise((res) => server.close(() => res()));

const client = (base) => {
  const parse = async (r) => {
    const j = await r.json();
    if (!r.ok) throw new Error(`HTTP ${r.status}: ${j?.error ?? JSON.stringify(j)}`);
    return j;
  };
  return {
    get: (p) => fetch(`${base}${p}`).then(parse),
    post: (p, body) => fetch(`${base}${p}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}),
    }).then(parse),
  };
};

const waitFor = async (fn, label, ms = 8000) => {
  const end = Date.now() + ms;
  let lastErr = null;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
      lastErr = null;
    } catch (e) {
      lastErr = e;
    }
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}${lastErr ? ` (last error: ${lastErr.message})` : ''}`);
    await sleep(10);
  }
};

// ===== Minimal in-test Nostr relay (WebSocket, NIP-01 subset) =====
// Handles REQ/EVENT/CLOSE, stores events, replays matching stored events on
// REQ, broadcasts live events to matching subscriptions, sends EOSE.
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function makeMockRelay() {
  const events = [];
  const clients = new Set();
  const send = (c, obj) => {
    const payload = Buffer.from(JSON.stringify(obj), 'utf8');
    const len = payload.length;
    let header;
    if (len < 126) header = Buffer.from([0x81, len]);
    else if (len < 65536) { header = Buffer.alloc(4); header[0] = 0x81; header[1] = 126; header.writeUInt16BE(len, 2); }
    else { header = Buffer.alloc(10); header[0] = 0x81; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
    try { c.socket.write(Buffer.concat([header, payload])); } catch { /* ignore */ }
  };
  const matches = (ev, filter) => {
    if (!filter) return true;
    if (Array.isArray(filter.kinds) && !filter.kinds.includes(ev.kind)) return false;
    if (Number.isFinite(filter.since) && (ev.created_at ?? 0) < filter.since) return false;
    if (Number.isFinite(filter.until) && (ev.created_at ?? 0) > filter.until) return false;
    for (const [k, v] of Object.entries(filter)) {
      if (!k.startsWith('#') || !Array.isArray(v)) continue;
      const letter = k.slice(1);
      const wanted = new Set(v.map(String));
      if (!(ev.tags ?? []).some((t) => t[0] === letter && wanted.has(String(t[1])))) return false;
    }
    return true;
  };
  const server = createServer((req, res) => { res.writeHead(426); res.end('websocket only'); });
  server.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    if (!key) { socket.destroy(); return; }
    const accept = createHash('sha1').update(key + GUID).digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.setNoDelay(true);
    const c = { socket, subs: new Map() };
    clients.add(c);
    let buf = Buffer.alloc(0);
    const handleText = (text) => {
      let msg;
      try { msg = JSON.parse(text); } catch { return; }
      if (!Array.isArray(msg)) return;
      if (msg[0] === 'EVENT' && msg[1] && typeof msg[1] === 'object') {
        const ev = msg[1];
        if (!events.some((e) => e.id === ev.id)) events.push(ev);
        send(c, ['OK', ev.id, true, '']);
        for (const other of clients) {
          for (const [subId, filter] of other.subs) if (matches(ev, filter)) send(other, ['EVENT', subId, ev]);
        }
      } else if (msg[0] === 'REQ' && typeof msg[1] === 'string') {
        const subId = msg[1];
        const filter = msg[2] || {};
        c.subs.set(subId, filter);
        for (const ev of events) if (matches(ev, filter)) send(c, ['EVENT', subId, ev]);
        send(c, ['EOSE', subId]);
      } else if (msg[0] === 'CLOSE' && typeof msg[1] === 'string') {
        c.subs.delete(msg[1]);
      }
    };
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          off = 10;
        }
        let maskKey = null;
        if (masked) {
          if (buf.length < off + 4) return;
          maskKey = buf.subarray(off, off + 4);
          off += 4;
        }
        if (buf.length < off + len) return;
        const payload = Buffer.from(buf.subarray(off, off + len));
        buf = buf.subarray(off + len);
        if (maskKey) for (let i = 0; i < payload.length; i += 1) payload[i] ^= maskKey[i % 4];
        if (opcode === 0x1) handleText(payload.toString('utf8'));
        else if (opcode === 0x8) { try { socket.end(); } catch { /* ignore */ } return; }
        else if (opcode === 0x9) {
          try { socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload])); } catch { /* ignore */ }
        }
      }
    });
    const cleanup = () => { clients.delete(c); };
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  });
  return {
    events,
    listen: () => new Promise((res) => server.listen(0, '127.0.0.1', () => res(server.address().port))),
    close: () => new Promise((res) => {
      for (const c of clients) { try { c.socket.destroy(); } catch { /* ignore */ } }
      clients.clear();
      server.close(() => res());
    }),
    dropClients: () => {
      for (const c of [...clients]) {
        clients.delete(c);
        try { c.socket.destroy(); } catch { /* ignore */ }
      }
    },
    liveSubs: () => {
      let n = 0;
      for (const c of clients) n += c.subs.size;
      return n;
    },
  };
}

const roots = [];
const mkRoot = (tag) => {
  const r = mkdtempSync(join(tmpdir(), `logideal-watch-${tag}-`));
  roots.push(r);
  return r;
};
const openServers = [];
const track = (s) => { openServers.push(s); return s; };

try {
  // ===== 1. Folder channel: instant watcher + offline catch-up on restart =====
  {
    const rootA = mkRoot('folder-a');
    const rootB = mkRoot('folder-b');
    const inboxA = join(rootA, 'mailbox');
    const inboxB = join(rootB, 'mailbox');
    const money1 = join(rootA, 'money1.txt');
    const money2 = join(rootA, 'money2.txt');
    writeFileSync(money1, 'WATCH-FOLDER-1\n');
    writeFileSync(money2, 'WATCH-FOLDER-2\n');
    const apiA = track(await startServer(rootA));
    let apiB = track(await startServer(rootB));
    const A = client(apiA.base);
    let B = client(apiB.base);

    const alice = await A.post('/wallets', { name: 'alice' });
    const bob = await B.post('/wallets', { name: 'bob' });
    setCourierInbox(rootA, { kind: 'folder', path: inboxA });
    setCourierInbox(rootB, { kind: 'folder', path: inboxB });
    const cardA = await A.get(`/peers/card?wallet=${alice.walletId}`);
    const cardB = await B.get(`/peers/card?wallet=${bob.walletId}`);
    await A.post('/peers', { wallet: alice.walletId, card: cardB.card });
    await B.post('/peers', { wallet: bob.walletId, card: cardA.card });

    const statusB = await B.get(`/transport/status?wallet=${bob.walletId}`);
    assert.equal(statusB.watch.active, true, 'folder watcher is active');
    assert.equal(statusB.watch.channels[0].kind, 'folder');
    assert.equal(statusB.watch.channels[0].watch, true);

    // Watcher delivers a pushed deal without any manual /transport/pull.
    const tPost = Date.now();
    const deal1 = await A.post('/deals', {
      wallet: alice.walletId, title: 'watch folder deal 1', filePath: money1,
      faceValue: '1 test coin', terms: 'first line', designatedHero: bob.walletId,
    });
    assert.equal(deal1.push.ok, true, `push ok: ${JSON.stringify(deal1.push)}`);
    const seenByB = await waitFor(async () => {
      const list = await B.get(`/deals?wallet=${bob.walletId}`);
      return list.find((d) => d.id === deal1.id) || null;
    }, 'folder watcher to import the deal', 3000);
    const folderMs = Date.now() - tPost;
    assert.equal(seenByB.state, 'posted');
    assert.ok(folderMs < 2000, `folder watcher too slow: ${folderMs} ms`);
    console.log(`folder watcher: deal imported in ${folderMs} ms (no manual pull)`);

    // Offline receiver: sender still delivers to the mailbox; restart catches up.
    await closeServer(apiB.server);
    const deal2 = await A.post('/deals', {
      wallet: alice.walletId, title: 'watch folder deal 2', filePath: money2,
      faceValue: '1 test coin', terms: 'first line', designatedHero: bob.walletId,
    });
    assert.equal(deal2.push.ok, true, 'sender can deliver while receiver is offline');
    await sleep(300);
    assert.ok(readdirSync(inboxB).some((n) => n.endsWith('.box')), 'box waits in the folder while receiver is offline');
    const apiB2 = track(await startServer(rootB));
    B = client(apiB2.base);
    const tRestart = Date.now();
    const caughtUp = await waitFor(async () => {
      const list = await B.get(`/deals?wallet=${bob.walletId}`);
      return list.find((d) => d.id === deal2.id) || null;
    }, 'restarted receiver to import the waiting deal', 5000);
    assert.equal(caughtUp.state, 'posted');
    console.log(`folder offline catch-up: imported in ${Date.now() - tRestart} ms after restart`);
    await closeServer(apiA.server);
    await closeServer(apiB2.server);
  }

  // ===== 2. Nostr channel over an in-test relay: live subscription + reconnect + offline =====
  {
    const relay = makeMockRelay();
    const relayPort = await relay.listen();
    const relayUrl = `ws://127.0.0.1:${relayPort}`;
    const rootA = mkRoot('nostr-a');
    const rootB = mkRoot('nostr-b');
    const money1 = join(rootA, 'n1.txt');
    const money2 = join(rootA, 'n2.txt');
    const money3 = join(rootA, 'n3.txt');
    writeFileSync(money1, 'WATCH-NOSTR-1\n');
    writeFileSync(money2, 'WATCH-NOSTR-2\n');
    writeFileSync(money3, 'WATCH-NOSTR-3\n');
    const apiA = track(await startServer(rootA));
    let apiB = track(await startServer(rootB));
    const A = client(apiA.base);
    let B = client(apiB.base);

    const alice = await A.post('/wallets', { name: 'alice' });
    const bob = await B.post('/wallets', { name: 'bob' });
    setCourierInbox(rootA, { kind: 'nostr', relays: [relayUrl] });
    setCourierInbox(rootB, { kind: 'nostr', relays: [relayUrl] });
    setCourierRelays(rootA, [relayUrl]);
    setCourierRelays(rootB, [relayUrl]);
    const cardA = await A.get(`/peers/card?wallet=${alice.walletId}`);
    const cardB = await B.get(`/peers/card?wallet=${bob.walletId}`);
    assert.deepEqual(cardA.transport.relays, [relayUrl], 'pair card carries the test relay');
    await A.post('/peers', { wallet: alice.walletId, card: cardB.card });
    await B.post('/peers', { wallet: bob.walletId, card: cardA.card });

    const statusB = await B.get(`/transport/status?wallet=${bob.walletId}`);
    assert.equal(statusB.watch.active, true, 'nostr watcher is active');
    assert.equal(statusB.watch.channels[0].kind, 'nostr');
    // Both sides hold one live subscription (REQ) on the mock relay.
    await waitFor(() => relay.liveSubs() >= 2, 'both API watchers to subscribe', 3000);

    const tPost = Date.now();
    const deal1 = await A.post('/deals', {
      wallet: alice.walletId, title: 'watch nostr deal 1', filePath: money1,
      faceValue: '1 test coin', terms: 'first line', designatedHero: bob.walletId,
    });
    assert.equal(deal1.push.ok, true, `push ok: ${JSON.stringify(deal1.push)}`);
    assert.equal(deal1.push.transport, 'nostr');
    const seenByB = await waitFor(async () => {
      const list = await B.get(`/deals?wallet=${bob.walletId}`);
      return list.find((d) => d.id === deal1.id) || null;
    }, 'nostr watcher to import the deal', 3000);
    const nostrMs = Date.now() - tPost;
    assert.equal(seenByB.state, 'posted');
    assert.ok(nostrMs < 2000, `nostr watcher too slow: ${nostrMs} ms`);
    console.log(`nostr watcher: deal imported in ${nostrMs} ms (persistent subscription)`);

    // Simulated relay drop: clients must reconnect and keep receiving.
    relay.dropClients();
    await waitFor(() => relay.liveSubs() >= 2, 'watchers to reconnect after relay drop', 5000);
    const tReconnect = Date.now();
    const deal2 = await A.post('/deals', {
      wallet: alice.walletId, title: 'watch nostr deal 2', filePath: money2,
      faceValue: '1 test coin', terms: 'first line', designatedHero: bob.walletId,
    });
    assert.equal(deal2.push.ok, true);
    const afterReconnect = await waitFor(async () => {
      const list = await B.get(`/deals?wallet=${bob.walletId}`);
      return list.find((d) => d.id === deal2.id) || null;
    }, 'card after reconnect', 3000);
    assert.equal(afterReconnect.state, 'posted');
    console.log(`nostr reconnect: delivered in ${Date.now() - tReconnect} ms`);

    // Offline receiver: relay stores the event; restart pulls it (store-and-forward).
    await closeServer(apiB.server);
    const deal3 = await A.post('/deals', {
      wallet: alice.walletId, title: 'watch nostr deal 3', filePath: money3,
      faceValue: '1 test coin', terms: 'first line', designatedHero: bob.walletId,
    });
    assert.equal(deal3.push.ok, true);
    await sleep(200);
    const apiB2 = track(await startServer(rootB));
    B = client(apiB2.base);
    const caughtUp = await waitFor(async () => {
      const list = await B.get(`/deals?wallet=${bob.walletId}`);
      return list.find((d) => d.id === deal3.id) || null;
    }, 'restarted receiver to pull the stored nostr event', 5000);
    assert.equal(caughtUp.state, 'posted');
    const all = await B.get(`/deals?wallet=${bob.walletId}`);
    assert.equal(all.filter((d) => String(d.title).startsWith('watch nostr deal')).length, 3, 'all three deals present, no duplicates');
    await closeServer(apiA.server);
    await closeServer(apiB2.server);
    await relay.close();
  }

  // ===== 3. Transports without watch() fall back cleanly =====
  {
    registerTransport('no-watch-test', {
      capabilities: () => ({ server: 'none', stored: false, anonymous: true, maxBytes: 1024 }),
      async send() { return { ref: 'x' }; },
      async inbox() { return { messages: [] }; },
      async ack() { return { removed: 0 }; },
    });
    const handle = watchBoxes({ channel: { kind: 'no-watch-test' }, after: 0, onMessages() {} });
    assert.equal(handle.supported, false, 'transport without watch reports unsupported');
    handle.stop(); // no throw
  }

  console.log('watch e2e OK (folder fs.watch / nostr subscription / reconnect / offline / fallback)');
} finally {
  for (const s of openServers) { try { await closeServer(s.server); } catch { /* already closed */ } }
  for (const r of roots) { try { rmSync(r, { recursive: true, force: true }); } catch { /* ignore */ } }
}
