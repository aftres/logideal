// 传输插件（T16.x）——核心只把「盒子」交出去，通道不懂卡片、不碰钱包。
//
// 契约（这一节是"传输接口"的全部含义，改它等于改传输边界）：
//   {
//     label,
//     capabilities() -> { server, stored, anonymous, maxBytes, note },
//     send({ box, channel, secret })    -> { ref, duplicate? },
//     inbox({ channel, secret, after }) -> { messages: [{ ref, box, sha256?, at? }] },
//     ack({ channel, secret, refs })    -> { removed },
//   }
//
// channel 是「地址」，可以公开、可以写进名片：{ kind: 'relay', url, mailboxId } 之类。
// secret 是「钥匙」，只交给该拿的一方：写令牌给发送方，读令牌自己留着。
// 通道只搬不透明字节；盒子已经端到端加密并绑定邮筒号（见 src/transport.js）。
// 所以通道可以坏、可以看、可以换，卡片仍然只能由收件方打开。
//
// 内置通道只有两条：
//   relay  —— 自己开的中继（bin/logideal-relay.js），零依赖、盲存、离线可补送
//   folder —— 一个普通文件夹（U 盘、Syncthing、网盘都行），完全不需要服务器
// 想接别的东西（Nostr、邮件附件、公司内网）就自己 registerTransport()，不用改核心。
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, openSync, closeSync, writeSync, fsyncSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, watch as fsWatch } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readLocalConfig } from './adjudicator.js';
import { MAX_BOX_BYTES } from './transport.js';
import { DEFAULT_RELAYS, fetchEvents, publishEvent, subscribeEvents } from './nostr/relay.js';
import { signEvent } from './nostr/event.js';

const TRANSPORTS = new Map();

export function registerTransport(name, impl) {
  if (typeof name !== 'string' || !name.trim()) throw new Error('transport name must be a non-empty string');
  for (const fn of ['capabilities', 'send', 'inbox', 'ack']) {
    if (typeof impl?.[fn] !== 'function') throw new Error(`transport ${name} must implement ${fn}()`);
  }
  if (TRANSPORTS.has(name)) throw new Error(`transport already registered: ${name} (refusing to replace silently)`);
  TRANSPORTS.set(name, { name, label: impl.label || name, ...impl });
  return name;
}

export function getTransport(name) {
  const t = TRANSPORTS.get(name);
  if (!t) throw new Error(`transport not found: ${name} (registered: ${[...TRANSPORTS.keys()].join(', ') || 'none'})`);
  return t;
}

// 界面照实显示用：通道要不要服务器、会不会暂存、中继能不能看懂是谁在发。
export function listTransports() {
  return [...TRANSPORTS.values()].map((t) => ({ name: t.name, label: t.label, capabilities: t.capabilities() }));
}

export function transportFor(channel) {
  const kind = channel?.kind;
  if (!kind) throw new Error('transport channel is missing "kind"');
  return getTransport(kind);
}

function checkBox(box) {
  if (!Buffer.isBuffer(box)) throw new Error('transport box must be a Buffer');
  if (box.length === 0) throw new Error('transport box is empty');
  if (box.length > MAX_BOX_BYTES) {
    throw new Error(`transport box is ${box.length} bytes; the limit is ${MAX_BOX_BYTES} (4 MiB file cards are ~7.3 MB)`);
  }
  return box;
}

const sizeText = (n) => (n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MB` : `${(n / 1024).toFixed(1)} KB`);

// 高层入口：按 channel.kind 找通道，校验全局尺寸 + 通道自己的尺寸，再交出去。
// 通道自己报 maxBytes（比如 Nostr 只有 64 KB）：大文件卡在这里就被挡下，
// 用一句人话说清楚「这条通道装不下，换中继/文件夹」，而不是发到一半失败。
export async function sendBox({ channel, secret, box }) {
  const t = transportFor(channel);
  checkBox(box);
  const cap = t.capabilities?.() ?? {};
  const channelMax = Number.isFinite(cap?.maxBytes) && cap.maxBytes > 0
    ? Math.min(Number(cap.maxBytes), MAX_BOX_BYTES)
    : MAX_BOX_BYTES;
  if (box.length > channelMax) {
    throw new Error(`this channel (${t.label}) moves at most ${sizeText(channelMax)} per message; this one is ${sizeText(box.length)}. Big file cards need the relay or a shared folder.`);
  }
  const out = await t.send({ channel, secret, box });
  if (out?.ref == null || String(out.ref) === '') throw new Error(`transport ${t.name}.send returned no ref`);
  return { ref: String(out.ref), duplicate: !!out.duplicate, transport: t.name };
}

export async function receiveBoxes({ channel, secret, after = 0 }) {
  const t = transportFor(channel);
  const out = await t.inbox({ channel, secret, after });
  const raw = Array.isArray(out?.messages) ? out.messages : [];
  const messages = [];
  const skipped = [];
  // 一个坏盒子不应该拖垮整条收件箱：超限/不是 Buffer 的条目单独列出来，其余照常交付。
  for (const m of raw) {
    const ref = String(m?.ref ?? '');
    if (m?.oversize) { skipped.push({ ref, error: `box is ${m.size} bytes; the limit is ${MAX_BOX_BYTES}` }); continue; }
    try {
      messages.push({ ...m, ref, box: checkBox(m?.box) });
    } catch (e) {
      skipped.push({ ref, error: e.message });
    }
  }
  return { messages, skipped, transport: t.name };
}

export async function ackBoxes({ channel, secret, refs }) {
  const t = transportFor(channel);
  return t.ack({ channel, secret, refs: [...new Set((refs ?? []).map(String))] });
}

// Optional live receive: a transport may implement watch({channel, secret, after}, onMessages)
// and push new messages as they arrive. Transports without it return { supported: false }
// so callers keep their polling fallback. Box validation is the same as receiveBoxes().
export function watchBoxes({ channel, secret, after = 0, onMessages }) {
  const t = transportFor(channel);
  if (typeof onMessages !== 'function') throw new Error('watchBoxes needs an onMessages callback');
  if (typeof t.watch !== 'function') return { supported: false, stop() {} };
  const deliver = (rawList) => {
    const messages = [];
    const skipped = [];
    for (const m of Array.isArray(rawList) ? rawList : []) {
      const ref = String(m?.ref ?? '');
      if (m?.oversize) { skipped.push({ ref, error: `box is ${m.size} bytes; the limit is ${MAX_BOX_BYTES}` }); continue; }
      try {
        messages.push({ ...m, ref, box: checkBox(m?.box) });
      } catch (e) {
        skipped.push({ ref, error: e.message });
      }
    }
    if (messages.length) onMessages(messages, { skipped });
  };
  let stopped = false;
  let inner;
  try {
    inner = t.watch({ channel, secret, after }, deliver);
  } catch (e) {
    throw e;
  }
  return {
    supported: true,
    stop() {
      if (stopped) return;
      stopped = true;
      try { inner?.(); } catch { /* ignore */ }
    },
  };
}

// ===== 内置 1：relay —— 自己开的中继（bin/logideal-relay.js）=====
function relayUrl(base, path) {
  const root = String(base ?? '').trim().replace(/\/+$/, '');
  if (!root) throw new Error('relay channel is missing its url');
  return root + path;
}

async function relayCall(channel, path, secret, init = {}) {
  if (!secret) throw new Error(`relay ${path} needs a transport token`);
  const res = await fetch(relayUrl(channel.url, path), {
    ...init,
    headers: { ...(init.headers ?? {}), 'x-logideal-token': String(secret) },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    let detail = '';
    try { detail = (await res.json())?.error ?? ''; } catch { /* not json */ }
    throw new Error(`relay ${path} failed: ${res.status}${detail ? ` (${detail})` : ''}`);
  }
  return res;
}

export const relayChannel = (url, mailboxId) => ({ kind: 'relay', url: String(url), mailboxId: String(mailboxId) });

registerTransport('relay', {
  label: '自建盲中继',
  capabilities: () => ({
    server: 'user', stored: true, anonymous: true, maxBytes: MAX_BOX_BYTES,
    note: '中继只暂存看不懂的密文；要有一台常开的机器（自己的电脑、VPS 或隧道），我们不经手',
  }),
  async send({ channel, secret, box }) {
    const res = await relayCall(channel, '/push', secret, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: box,
    });
    const j = await res.json();
    if (!j?.ok) throw new Error('relay rejected the box');
    return { ref: String(j.seq), duplicate: !!j.duplicate };
  },
  async inbox({ channel, secret, after = 0 }) {
    const listRes = await relayCall(channel, `/pull?after=${Number(after) || 0}`, secret);
    const j = await listRes.json();
    const messages = [];
    for (const m of j?.messages ?? []) {
      const blobRes = await relayCall(channel, `/blob?seq=${m.seq}`, secret);
      const box = Buffer.from(await blobRes.arrayBuffer());
      const sha256 = createHash('sha256').update(box).digest('hex');
      // 中继是陌生人：它说是什么不算，收到后自己再算一遍。
      if (m.sha256 && m.sha256 !== sha256) throw new Error(`relay blob ${m.seq} does not match its manifest hash`);
      messages.push({ ref: String(m.seq), box, sha256, at: new Date((m.ts ?? 0) * 1000).toISOString() });
    }
    return { messages };
  },
  async ack({ channel, secret, refs }) {
    const res = await relayCall(channel, '/ack', secret, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ seqs: (refs ?? []).map(Number) })),
    });
    const j = await res.json();
    return { removed: Number(j?.deleted ?? 0) };
  },
});

// ===== 内置 2：folder —— 一个普通文件夹，完全不用服务器 =====
// 双方各有一个「自己的收件文件夹」。发送方往里放盒子，接收方取走后删除。
// 文件夹怎么到对方手里不管：U 盘、Syncthing、iCloud/OneDrive、公司共享盘都行。
// 这条通道没有令牌：能写这个文件夹的人就能往里塞盒子——但盒子是加密且绑定邮筒号的，
// 塞进去也打不开、也冒充不了签名。适合同步盘这种本来就只有两人能碰的目录。
const BOX_NAME = /^[0-9a-f]{64}\.box$/;

export const folderChannel = (dir) => ({ kind: 'folder', path: String(dir) });

function fsyncDirBestEffort(dir) {
  try {
    const fd = openSync(dir, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
  } catch { /* Windows / unsupported filesystems */ }
}

function sha256Of(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

// F-04 folder mailbox shape: append-only content-addressed log.
// A message is only visible under `<sha256>.box` after a complete write,
// file fsync and atomic rename. Temporary, partial or renamed-in-flight files
// do not match BOX_NAME and are therefore ignored until complete.
function quarantineEntry(dir, name) {
  try {
    const safe = `.quarantine.${Date.now().toString(36)}.${randomBytes(4).toString('hex')}.${name}`;
    renameSync(join(dir, name), join(dir, safe));
    return true;
  } catch {
    return false;
  }
}

function readFolderBox(dir, name) {
  const file = join(dir, name);
  let size;
  try { size = statSync(file).size; } catch { return null; }
  if (size > MAX_BOX_BYTES) return { ref: name, size, oversize: true };
  let box;
  try { box = readFileSync(file); } catch { return null; }
  const expected = name.slice(0, 64);
  const actual = sha256Of(box);
  if (actual !== expected) {
    // Partial, corrupted or misnamed content is never half-applied: quarantine it.
    quarantineEntry(dir, name);
    return null;
  }
  return { ref: name, box, sha256: actual };
}

registerTransport('folder', {
  label: '共享文件夹（U 盘 / 同步盘）',
  capabilities: () => ({
    server: 'none', stored: true, anonymous: false, maxBytes: MAX_BOX_BYTES,
    note: '不需要服务器；文件夹由你和他自己同步。谁能写这个文件夹，谁就能往里投盒子（打不开，但能塞）',
  }),
  async send({ channel, box }) {
    const dir = resolve(String(channel?.path ?? ''));
    if (!channel?.path) throw new Error('folder channel is missing its path');
    mkdirSync(dir, { recursive: true });
    const sha256 = sha256Of(box);
    const name = `${sha256}.box`;
    const target = join(dir, name);
    if (existsSync(target)) {
      try {
        if (sha256Of(readFileSync(target)) === sha256) return { ref: name, duplicate: true };
      } catch { /* fall through: quarantine corrupt target and rewrite */ }
      quarantineEntry(dir, name);
    }
    // Unique temp name + fsync + atomic rename: other readers either see no
    // file or the complete content-addressed box, never a partial write.
    const tmp = join(dir, `.${sha256}.${process.pid}.${Date.now().toString(36)}.${randomBytes(4).toString('hex')}.tmp`);
    try {
      const fd = openSync(tmp, 'w');
      try {
        let off = 0;
        while (off < box.length) off += writeSync(fd, box, off, box.length - off);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(tmp, target);
      fsyncDirBestEffort(dir);
    } finally {
      try { if (existsSync(tmp)) unlinkSync(tmp); } catch { /* ignore */ }
    }
    return { ref: name, duplicate: false };
  },
  async inbox({ channel }) {
    const dir = resolve(String(channel?.path ?? ''));
    if (!channel?.path) throw new Error('folder channel is missing its path');
    if (!existsSync(dir)) return { messages: [] };
    const messages = [];
    for (const name of readdirSync(dir)) {
      if (!BOX_NAME.test(name)) continue; // ignore unrelated files and incomplete temp files
      const msg = readFolderBox(dir, name);
      if (msg) messages.push(msg);
    }
    messages.sort((a, b) => (a.ref < b.ref ? -1 : 1));
    return { messages };
  },
  async ack({ channel, refs }) {
    const dir = resolve(String(channel?.path ?? ''));
    let removed = 0;
    for (const ref of refs ?? []) {
      if (!BOX_NAME.test(ref)) continue;
      try { unlinkSync(join(dir, ref)); removed += 1; } catch { /* already gone */ }
    }
    return { removed };
  },
  // Live receive: fs.watch triggers a debounced scan (~50 ms), plus a 5 s
  // safety rescan for platforms where fs.watch misses events or the directory
  // appears later. Existing boxes found on the first scan are delivered too
  // (catch-up after being offline).
  watch({ channel }, onMessages) {
    const dir = resolve(String(channel?.path ?? ''));
    if (!channel?.path) throw new Error('folder channel is missing its path');
    let stopped = false;
    let watcher = null;
    let debounce = null;
    // Every scan emits whatever boxes are still in the directory: acked boxes
    // are deleted by ack(), so a remaining file is either new or a card whose
    // import failed (e.g. its pair card has not arrived yet) and should retry.
    const scan = () => {
      if (stopped) return;
      let names;
      try { names = readdirSync(dir); } catch { return; }
      const fresh = [];
      for (const name of names) {
        if (!BOX_NAME.test(name)) continue;
        const msg = readFolderBox(dir, name);
        if (msg) fresh.push(msg);
      }
      if (fresh.length) onMessages(fresh);
    };
    const kick = () => {
      if (stopped) return;
      if (debounce) clearTimeout(debounce);
      debounce = setTimeout(() => { debounce = null; scan(); }, 50);
      if (typeof debounce.unref === 'function') debounce.unref();
    };
    const ensureWatcher = () => {
      if (stopped || watcher) return;
      try {
        mkdirSync(dir, { recursive: true }); // inbox dir may not exist until first send
        watcher = fsWatch(dir, { persistent: false }, () => kick());
        watcher.on('error', () => { try { watcher?.close(); } catch { /* ignore */ } watcher = null; });
      } catch { watcher = null; }
    };
    scan();
    ensureWatcher();
    const rescan = setInterval(() => { ensureWatcher(); scan(); }, 5000);
    if (typeof rescan.unref === 'function') rescan.unref();
    return () => {
      stopped = true;
      if (debounce) clearTimeout(debounce);
      clearInterval(rescan);
      try { watcher?.close(); } catch { /* ignore */ }
      watcher = null;
    };
  },
});

// ===== 内置 3：nostr —— 免费公共中继，只适合小包裹 =====
// 事件 content = 盒子的 base64（Nostr 是文本协议，二进制只能编码一次）。
// 中继看得到：标签、时间、大小、发事件的公钥；看不到内容（盒子端到端加密）。
// 没有读/写令牌：知道标签的人都能往里塞，但塞进去也打不开；接收方按事件 id 去重。
export const NOSTR_MAX_BOX_BYTES = 40 * 1024; // base64 后约 54 KB，仍在多数中继 64 KB 以内

export const nostrChannel = (tag, relays = DEFAULT_RELAYS) => ({
  kind: 'nostr',
  tag: String(tag),
  relays: (Array.isArray(relays) ? relays : [relays]).map(String),
});

registerTransport('nostr', {
  label: 'Nostr 公共中继（小包裹）',
  capabilities: () => ({
    server: 'community', stored: true, anonymous: true, maxBytes: NOSTR_MAX_BOX_BYTES,
    note: '免费公共中继，不用自己开机器；只适合小卡片（密码、名片、小文本），文件卡请走中继/文件夹；保留多久由中继决定',
  }),
  async send({ channel, secret, box }) {
    if (!channel?.tag) throw new Error('nostr channel is missing its tag');
    const hex = String(secret ?? '').trim();
    if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error('nostr send needs a 32-byte hex secret key');
    const event = signEvent({
      kind: 1,
      tags: [['t', String(channel.tag)], ['client', 'logideal']],
      content: box.toString('base64'),
    }, Buffer.from(hex, 'hex'));
    const out = await publishEvent(event, channel.relays ?? DEFAULT_RELAYS, { firstOk: true });
    if (!out.ok) {
      const why = out.results.map((r) => `${r.relay}: ${r.error || r.reason || 'rejected'}`).join('; ');
      throw new Error(`no nostr relay accepted the box (${why})`);
    }
    return { ref: event.id };
  },
  async inbox({ channel, after = 0 }) {
    if (!channel?.tag) throw new Error('nostr channel is missing its tag');
    const filter = { kinds: [1], '#t': [String(channel.tag)], limit: 100 };
    const since = Number(after);
    if (Number.isFinite(since) && since > 0) filter.since = Math.floor(since);
    const out = await fetchEvents({ relays: channel.relays ?? DEFAULT_RELAYS, filter });
    const messages = [];
    for (const ev of out.events) {
      if (typeof ev.content !== 'string' || ev.content === '') continue;
      let box;
      try { box = Buffer.from(ev.content, 'base64'); } catch { continue; }
      if (box.length === 0) continue;
      messages.push({ ref: ev.id, box, at: new Date((ev.created_at ?? 0) * 1000).toISOString(), event: ev });
    }
    messages.sort((a, b) => (a.at < b.at ? -1 : 1));
    return { messages };
  },
  // Live receive: persistent REQ subscription per relay (see subscribeEvents).
  // Backlog from before the watcher started is pulled once by the startup
  // pull; the subscription starts a few seconds in the past so nothing slips
  // through the gap between pull and subscribe (seen sets drop duplicates).
  watch({ channel, after = 0 }, onMessages) {
    if (!channel?.tag) throw new Error('nostr channel is missing its tag');
    const since = Number.isFinite(Number(after)) && Number(after) > 0
      ? Math.floor(Number(after))
      : Math.floor(Date.now() / 1000) - 5;
    const filter = { kinds: [1], '#t': [String(channel.tag)], since };
    const sub = subscribeEvents({
      relays: channel.relays ?? DEFAULT_RELAYS,
      filter,
      onEvent(ev) {
        if (typeof ev.content !== 'string' || ev.content === '') return;
        let box;
        try { box = Buffer.from(ev.content, 'base64'); } catch { return; }
        if (!box.length) return;
        const at = new Date((ev.created_at ?? 0) * 1000).toISOString();
        onMessages([{ ref: ev.id, box, at }]);
      },
    });
    return () => sub.stop();
  },
  // 中继不归我们管，删不了；保留期由各中继决定，接收方按事件 id 去重即可。
  async ack() { return { removed: 0 }; },
});

// ===== 配置（跟 AI 那套一样：env > data/config.json）=====
// config.json: { relayUrl, transportPlugin }
export function effectiveTransportSettings(root, env = process.env) {
  const cfg = readLocalConfig(root);
  const pick = (envKey, cfgKey) => {
    const v = env[envKey];
    return v != null && String(v).trim() !== '' ? String(v) : String(cfg[cfgKey] ?? '');
  };
  return {
    relayUrl: pick('LOGIDEAL_RELAY_URL', 'relayUrl').trim(),
    transportPlugin: pick('LOGIDEAL_TRANSPORT_PLUGIN', 'transportPlugin').trim(),
  };
}

// 探活：中继是否在线、是不是这个协议。超时就算不可用，不许把「连不上」说成「没问题」。
export async function probeRelay(url, timeoutMs = 5000) {
  try {
    const res = await fetch(relayUrl(url, '/health'), { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
    const j = await res.json();
    return { ok: j?.ok === true, relay: j?.relay ?? null, note: j?.messages ?? null };
  } catch (e) {
    return { ok: false, error: e.name === 'TimeoutError' ? 'timeout' : e.message };
  }
}

// ===== 自定义通道：一个文件就是一个插件 =====
// 文件里可以 export default { name, label, capabilities, send, inbox, ack }，
// 也可以 export default ({ registerTransport }) => { ...; return 'my-name'; }。
export async function loadTransportPlugin(spec) {
  if (!spec) return null;
  const path = resolve(String(spec));
  if (!existsSync(path)) throw new Error(`transport plugin not found: ${path}`);
  const mod = await import(pathToFileURL(path).href);
  const plugin = mod.default ?? mod.transport ?? mod;
  if (typeof plugin === 'function') {
    const out = await plugin({ registerTransport, getTransport, listTransports });
    const name = typeof out === 'object' && out ? out.name : out;
    if (typeof name !== 'string' || !name.trim()) throw new Error('transport plugin register() must return the channel name');
    getTransport(name); // 返回的名字必须真的注册过，不能只是嘴上说说
    return name;
  }
  if (plugin && typeof plugin === 'object' && plugin.name) return registerTransport(plugin.name, plugin);
  throw new Error('transport plugin must export { name, send, inbox, ack, capabilities } or a register() function that returns the channel name');
}

export async function loadConfiguredTransportPlugin(root, env = process.env) {
  const { transportPlugin } = effectiveTransportSettings(root, env);
  return transportPlugin ? loadTransportPlugin(transportPlugin) : null;
}
