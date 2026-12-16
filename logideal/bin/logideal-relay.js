#!/usr/bin/env node
// LogiDeal blind relay v1 prototype — zero dependencies, stores opaque boxes.
// It never parses a card, never sees a key, and never holds plaintext.
// Auth: self-certifying write/read tokens signed by the recipient's transport
// key (see src/transport.js). A write token cannot pull or delete; a read
// token never leaves the recipient.
import { createServer } from 'node:http';
import { mkdirSync, readFileSync, writeFileSync, unlinkSync, createReadStream } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { verifyToken, MAX_BOX_BYTES } from '../src/transport.js';

const MAX_BODY = MAX_BOX_BYTES;             // 8 MB: a 4 MiB file card is ~7.5 MB once sealed
const MAX_MAILBOX_BYTES = 64 * 1024 * 1024; // per mailbox
const MAX_MESSAGES = 200;                   // per mailbox
const DEFAULT_TTL_SEC = 14 * 24 * 3600;

const nowSec = () => Math.floor(Date.now() / 1000);

function sendJson(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': body.length });
  res.end(body);
}

function readBody(req, max) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > max) {
        // stop consuming but keep the socket alive so the 413 can be written;
        // destroying here makes the client see a reset instead of an answer
        req.pause();
        reject(Object.assign(new Error(`body too large (max ${max} bytes)`), { code: 413 }));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export function createRelayServer(opts = {}) {
  const dataDir = opts.dataDir ?? join(process.cwd(), 'relay-data');
  const ttlSec = opts.ttlSec ?? DEFAULT_TTL_SEC;
  const maxBytes = opts.maxBytes ?? MAX_BODY;
  const maxMessages = opts.maxMessages ?? MAX_MESSAGES;
  const maxMailboxBytes = opts.maxMailboxBytes ?? MAX_MAILBOX_BYTES;
  const root = join(dataDir, 'mailboxes');
  mkdirSync(root, { recursive: true });

  const mailboxDir = (id) => join(root, id);
  const metaPath = (id) => join(mailboxDir(id), 'meta.json');
  const seqPath = (id) => join(mailboxDir(id), 'seq');

  function loadMeta(id) {
    try {
      const raw = JSON.parse(readFileSync(metaPath(id), 'utf8'));
      return Array.isArray(raw) ? raw : [];
    } catch {
      return [];
    }
  }

  function saveMeta(id, meta) {
    mkdirSync(mailboxDir(id), { recursive: true });
    writeFileSync(metaPath(id), JSON.stringify(meta));
  }

  // 序号只增不减：客户端用 ?after=<seq> 拉增量，删过的号不能被下一条消息重用，
  // 否则「删完再发」会让带游标的客户端永远看不到新消息。
  function nextSeq(id) {
    let last = 0;
    try { last = Number(readFileSync(seqPath(id), 'utf8')) || 0; } catch { /* first push */ }
    const next = last + 1;
    mkdirSync(mailboxDir(id), { recursive: true });
    writeFileSync(seqPath(id), String(next));
    return next;
  }

  function cleanup(id, meta) {
    const cutoff = nowSec() - ttlSec;
    const keep = [];
    for (const m of meta) {
      if (m.ts >= cutoff) { keep.push(m); continue; }
      try { unlinkSync(join(mailboxDir(id), `${m.seq}.bin`)); } catch { /* already gone */ }
    }
    if (keep.length !== meta.length) saveMeta(id, keep);
    return keep;
  }

  function auth(req, role) {
    const token = req.headers['x-logideal-token'];
    if (!token) throw Object.assign(new Error('missing transport token'), { code: 401 });
    try {
      return verifyToken(String(token), role);
    } catch (err) {
      throw Object.assign(new Error(err.message), { code: 403 });
    }
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    try {
      if (req.method === 'GET' && url.pathname === '/health') {
        return sendJson(res, 200, { ok: true, relay: 'logideal-relay/1', messages: 'opaque boxes only' });
      }

      if (req.method === 'POST' && url.pathname === '/push') {
        const { mailboxId } = auth(req, 'write');
        const body = await readBody(req, maxBytes);
        if (body.length === 0) throw Object.assign(new Error('empty box'), { code: 400 });
        const sha256 = createHash('sha256').update(body).digest('hex');
        let meta = cleanup(mailboxId, loadMeta(mailboxId));
        const dup = meta.find((m) => m.sha256 === sha256);
        if (dup) return sendJson(res, 200, { ok: true, seq: dup.seq, duplicate: true });

        const bytes = meta.reduce((n, m) => n + m.size, 0);
        if (meta.length >= maxMessages) throw Object.assign(new Error('mailbox message quota reached'), { code: 429 });
        if (bytes + body.length > maxMailboxBytes) throw Object.assign(new Error('mailbox byte quota reached'), { code: 429 });

        const seq = nextSeq(mailboxId);
        mkdirSync(mailboxDir(mailboxId), { recursive: true });
        writeFileSync(join(mailboxDir(mailboxId), `${seq}.bin`), body);
        meta.push({ seq, size: body.length, sha256, ts: nowSec() });
        saveMeta(mailboxId, meta);
        return sendJson(res, 200, { ok: true, seq, duplicate: false });
      }

      if (req.method === 'GET' && url.pathname === '/pull') {
        const { mailboxId } = auth(req, 'read');
        const after = Number(url.searchParams.get('after') ?? 0);
        const meta = cleanup(mailboxId, loadMeta(mailboxId)).filter((m) => m.seq > after);
        return sendJson(res, 200, { ok: true, messages: meta });
      }

      if (req.method === 'GET' && url.pathname === '/blob') {
        const { mailboxId } = auth(req, 'read');
        const seq = Number(url.searchParams.get('seq'));
        const meta = cleanup(mailboxId, loadMeta(mailboxId)).find((m) => m.seq === seq);
        if (!meta) return sendJson(res, 404, { error: 'no such message' });
        const file = join(mailboxDir(mailboxId), `${seq}.bin`);
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': meta.size });
        return createReadStream(file).pipe(res);
      }

      if (req.method === 'POST' && url.pathname === '/ack') {
        const { mailboxId } = auth(req, 'read');
        const body = await readBody(req, 64 * 1024);
        let seqs;
        try { seqs = JSON.parse(body.toString('utf8')).seqs; } catch { throw Object.assign(new Error('bad ack body'), { code: 400 }); }
        if (!Array.isArray(seqs)) throw Object.assign(new Error('ack must carry seqs[]'), { code: 400 });
        const drop = new Set(seqs.map(Number));
        const meta = cleanup(mailboxId, loadMeta(mailboxId));
        const keep = [];
        for (const m of meta) {
          if (drop.has(m.seq)) {
            try { unlinkSync(join(mailboxDir(mailboxId), `${m.seq}.bin`)); } catch { /* gone */ }
          } else keep.push(m);
        }
        saveMeta(mailboxId, keep);
        return sendJson(res, 200, { ok: true, deleted: meta.length - keep.length });
      }

      return sendJson(res, 404, { error: 'not found' });
    } catch (err) {
      return sendJson(res, err.code ?? 500, { error: err.message ?? 'relay error' });
    }
  });

  return { server, dataDir, root };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const port = Number(process.env.PORT ?? 8788);
  const host = process.env.HOST ?? '127.0.0.1';
  const dataDir = process.env.RELAY_DATA ?? join(process.cwd(), 'relay-data');
  const ttlSec = Number(process.env.RELAY_TTL_DAYS ?? 14) * 24 * 3600;
  const { server } = createRelayServer({ dataDir, ttlSec });
  server.listen(port, host, () => {
    const actual = server.address().port;
    console.log(`logideal relay v1 listening on http://${host}:${actual}`);
    console.log(`data: ${dataDir}  ttl: ${Math.round(ttlSec / 3600)}h  max box: ${MAX_BODY} bytes`);
    if (host === '127.0.0.1') console.log('only this machine can reach it (LAN/tunnel: set HOST=0.0.0.0)');
  });
  const shutdown = () => server.close(() => process.exit(0));
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
