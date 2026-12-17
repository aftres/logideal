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

function connect(url, opts, timeoutMs, onWs) {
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
    try { ws = openWebSocket(url, opts); onWs?.(ws); } catch (e) { done(e); return; }
    ws.on('open', () => done(null));
    ws.on('error', (e) => done(e));
    ws.on('close', () => done(new Error('closed before open')));
  });
}

async function publishOne(url, event, timeoutMs, opts, onWs) {
  const ws = await connect(url, opts, Math.min(timeoutMs, 6000), onWs);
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
  // firstOk: resolve as soon as one relay accepts; close the rest. Used by
  // courier sends so a dead/slow relay cannot hold every send for seconds.
  if (opts.firstOk) {
    return new Promise((resolve) => {
      const sockets = new Set();
      const results = new Array(list.length);
      let pending = list.length;
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        resolve({
          ok: results.some((r) => r?.ok === true),
          results: list.map((relay, i) => results[i] ?? { relay, ok: false, skipped: true }),
        });
      };
      list.forEach((url, i) => {
        publishOne(url, event, timeoutMs, opts, (ws) => sockets.add(ws)).then((r) => {
          if (settled) return;
          results[i] = { relay: url, ...r };
          if (r.ok) {
            finish();
            for (const ws of sockets) { try { ws.close(); } catch { /* ignore */ } }
            sockets.clear();
            return;
          }
          pending -= 1;
          if (pending === 0) finish();
        }).catch((e) => {
          if (settled) return;
          results[i] = { relay: url, ok: false, error: String(e?.message ?? e) };
          pending -= 1;
          if (pending === 0) finish();
        });
      });
    });
  }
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

// Persistent subscription: one long-lived socket per relay, keeps receiving
// matching events and reconnects with backoff if a relay drops. Used by
// courier watch so cards arrive in near real time instead of waiting for polling.
// `opts` is forwarded to openWebSocket (tests can inject WebSocketImpl).
export function subscribeEvents({ relays, filter, onEvent, onStatus, opts = {} } = {}) {
  const list = [...new Set((relays ?? DEFAULT_RELAYS).map((r) => String(r).trim()).filter(Boolean))];
  const sub = 'logideal-watch-' + Math.random().toString(36).slice(2, 10);
  const seenIds = new Set();
  const conns = new Map();
  let stopped = false;

  const remember = (id) => {
    if (seenIds.has(id)) return false;
    seenIds.add(id);
    if (seenIds.size > 5000) seenIds.delete(seenIds.values().next().value);
    return true;
  };

  const schedule = (url, entry) => {
    if (stopped) return;
    const delay = entry.attempts === 0 ? 200 : Math.min(10000, 1000 * 2 ** Math.min(entry.attempts - 1, 4));
    entry.attempts += 1;
    entry.timer = setTimeout(() => {
      entry.timer = null;
      connect(url, entry);
    }, delay);
    if (typeof entry.timer.unref === 'function') entry.timer.unref();
  };

  const connect = (url, entry) => {
    if (stopped) return;
    let ws;
    try {
      ws = openWebSocket(url, opts);
    } catch (e) {
      onStatus?.({ relay: url, state: 'retrying', error: String(e?.message ?? e) });
      schedule(url, entry);
      return;
    }
    entry.ws = ws;
    let live = false;
    const drop = (state, error) => {
      if (entry.ws !== ws) return;
      entry.ws = null;
      try { ws.close(); } catch { /* ignore */ }
      if (!stopped) {
        onStatus?.({ relay: url, state, ...(error ? { error } : {}) });
        schedule(url, entry);
      }
    };
    ws.on('open', () => {
      if (stopped || entry.ws !== ws) return;
      try { ws.send(JSON.stringify(['REQ', sub, filter])); } catch (e) { drop('retrying', String(e?.message ?? e)); }
    });
    ws.on('message', (raw) => {
      if (stopped || entry.ws !== ws) return;
      let msg;
      try { msg = JSON.parse(String(raw)); } catch { return; }
      if (!Array.isArray(msg)) return;
      if (msg[0] === 'EVENT' && msg[1] === sub && msg[2] && typeof msg[2].id === 'string') {
        if (!remember(msg[2].id)) return;
        try { onEvent?.(msg[2], { relay: url }); } catch { /* a bad event must not kill the subscription */ }
      } else if (msg[0] === 'EOSE' && msg[1] === sub) {
        if (!live) {
          live = true;
          entry.attempts = 0;
          onStatus?.({ relay: url, state: 'live' });
        }
      } else if (msg[0] === 'CLOSED' && msg[1] === sub) {
        drop('retrying', `closed: ${String(msg[2] ?? '').slice(0, 160)}`);
      } else if (msg[0] === 'NOTICE') {
        onStatus?.({ relay: url, state: live ? 'live' : 'connecting', notice: String(msg[1] ?? '').slice(0, 160) });
      }
    });
    ws.on('error', (e) => drop('retrying', String(e?.message ?? e)));
    ws.on('close', () => drop('retrying', 'closed'));
  };

  for (const url of list) {
    const entry = { ws: null, timer: null, attempts: 0 };
    conns.set(url, entry);
    connect(url, entry);
  }

  return {
    stop() {
      if (stopped) return;
      stopped = true;
      for (const [url, entry] of conns) {
        if (entry.timer) clearTimeout(entry.timer);
        entry.timer = null;
        const ws = entry.ws;
        entry.ws = null;
        if (ws) { try { ws.close(); } catch { /* ignore */ } }
        onStatus?.({ relay: url, state: 'stopped' });
      }
      conns.clear();
    },
  };
}
