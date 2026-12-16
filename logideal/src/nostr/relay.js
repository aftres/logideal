// Nostr 中继客户端：发布一条事件、按过滤器取事件。
// 免费公共中继没有账号、没有注册：事件签名正确就收，收得到就取。
// 这里只负责「搬事件」；内容是否可信由信封签名和盒子解密负责。
import { openWebSocket } from './ws.js';

export const DEFAULT_RELAYS = [
  'wss://relay.nostr.net',
  'wss://relay.fountain.fm',
  'wss://relay.sovbit.host',
  'wss://relay.lightning.pub',
  'wss://nos.lol',
  'wss://relay.damus.io',
];

function connect(url, opts, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let ws;
    const done = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) { try { ws?.close(); } catch { /* ignore */ } reject(err); } else resolve(ws);
    };
    const timer = setTimeout(() => done(new Error('connect timeout')), timeoutMs);
    try { ws = openWebSocket(url, opts); } catch (e) { done(e); return; }
    ws.on('open', () => done(null));
    ws.on('error', (e) => done(e));
    ws.on('close', () => done(new Error('closed before open')));
  });
}

async function publishOne(url, event, timeoutMs, opts) {
  const ws = await connect(url, opts, Math.min(timeoutMs, 6000));
  return new Promise((resolve) => {
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { ws.close(); } catch { /* ignore */ }
      resolve(value);
    };
    const timer = setTimeout(() => finish({ ok: false, error: 'timeout waiting for OK' }), timeoutMs);
    ws.on('message', (raw) => {
      let msg;
      try { msg = JSON.parse(String(raw)); } catch { return; }
      if (!Array.isArray(msg)) return;
      if (msg[0] === 'OK' && msg[1] === event.id) finish({ ok: msg[2] === true, reason: String(msg[3] ?? '') });
      else if (msg[0] === 'NOTICE') finish({ ok: false, error: `notice: ${String(msg[1] ?? '').slice(0, 160)}` });
      else if (msg[0] === 'CLOSED' && msg[1] === 'publish') finish({ ok: false, error: `closed: ${String(msg[2] ?? '').slice(0, 160)}` });
    });
    ws.on('error', (e) => finish({ ok: false, error: e.message }));
    ws.on('close', () => finish({ ok: false, error: 'closed before OK' }));
    try { ws.send(JSON.stringify(['EVENT', event])); } catch (e) { finish({ ok: false, error: e.message }); }
  });
}

export async function publishEvent(event, relays, opts = {}) {
  const list = [...new Set((relays ?? DEFAULT_RELAYS).map((r) => String(r).trim()).filter(Boolean))];
  if (list.length === 0) throw new Error('no nostr relays configured');
  const timeoutMs = opts.timeoutMs ?? 8000;
  const results = await Promise.all(list.map(async (relay) => {
    try {
      return { relay, ...(await publishOne(relay, event, timeoutMs, opts)) };
    } catch (e) {
      return { relay, ok: false, error: e.message };
    }
  }));
  return { ok: results.some((r) => r.ok), results };
}

async function fetchOne(url, filter, timeoutMs, opts, sink) {
  let ws;
  try {
    ws = await connect(url, opts, Math.min(timeoutMs, 6000));
  } catch (e) {
    return { relay: url, events: 0, error: e.message };
  }
  const sub = 'logideal-' + Math.random().toString(36).slice(2, 10);
  return new Promise((resolve) => {
    let done = false;
    let count = 0;
    const finish = (error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { ws.send(JSON.stringify(['CLOSE', sub])); } catch { /* ignore */ }
      try { ws.close(); } catch { /* ignore */ }
      resolve({ relay: url, events: count, error: error ?? null });
    };
    const timer = setTimeout(() => finish('timeout'), timeoutMs);
    ws.on('message', (raw) => {
      let msg;
      try { msg = JSON.parse(String(raw)); } catch { return; }
      if (!Array.isArray(msg)) return;
      if (msg[0] === 'EVENT' && msg[1] === sub && msg[2] && typeof msg[2].id === 'string') {
        if (!sink.has(msg[2].id)) { sink.set(msg[2].id, msg[2]); count += 1; }
      } else if (msg[0] === 'EOSE' && msg[1] === sub) {
        finish(null);
      } else if (msg[0] === 'CLOSED' && msg[1] === sub) {
        finish(`closed: ${String(msg[2] ?? '').slice(0, 160)}`);
      } else if (msg[0] === 'NOTICE') {
        finish(`notice: ${String(msg[1] ?? '').slice(0, 160)}`);
      }
    });
    ws.on('error', (e) => finish(e.message));
    ws.on('close', () => finish('closed'));
    try { ws.send(JSON.stringify(['REQ', sub, filter])); } catch (e) { finish(e.message); }
  });
}

export async function fetchEvents({ relays, filter, timeoutMs = 8000, ...opts }) {
  const list = [...new Set((relays ?? DEFAULT_RELAYS).map((r) => String(r).trim()).filter(Boolean))];
  if (list.length === 0) throw new Error('no nostr relays configured');
  const sink = new Map();
  const results = await Promise.all(list.map((url) => fetchOne(url, filter, timeoutMs, opts, sink)));
  return { events: [...sink.values()], results };
}
