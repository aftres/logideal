#!/usr/bin/env node
// LogiDeal transport CLI（Nostr 小包裹）——跨机验收用：
//   invite  生成一个邀请码（公钥 + 邮筒号 + 中继），交给对方
//   send    把一段文字或一个小文件封成盒子，发到公共中继
//   inbox   按自己的邮筒号取回，能解开的才打印
// 这里只搬盒子：卡片签名、recordHash、钱包身份都不受影响。
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { basename, join, resolve } from 'node:path';
import {
  createTransportIdentity, exportTransportIdentity, importTransportIdentity,
  openBox, sealBox, transportPublicFromB64,
} from '../src/transport.js';
import { NOSTR_MAX_BOX_BYTES, nostrChannel, receiveBoxes, sendBox } from '../src/transports.js';
import { nostrSecretFromTransport } from '../src/nostr/event.js';
import { DEFAULT_RELAYS } from '../src/nostr/relay.js';
import { probeRelays } from '../src/nostr/relay-probe.js';

const argv = process.argv.slice(2);
const cmd = argv[0];
const flag = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
};
const flags = (name) => argv.reduce((out, a, i) => (a === `--${name}` && argv[i + 1] ? (out.push(argv[i + 1]), out) : out), []);
const has = (name) => argv.includes(`--${name}`);
const usage = () => {
  console.log(`LogiDeal transport (Nostr)

  node bin/logideal-transport.js invite [--data <dir>] [--relay <wss://...>] [--no-probe]
  node bin/logideal-transport.js send --to <invite> --text "<message>" [--data <dir>]
  node bin/logideal-transport.js send --to <invite> --file <path> [--data <dir>]
  node bin/logideal-transport.js inbox [--data <dir>] [--wait <seconds>] [--out <dir>] [--json] [--relay <wss://...>]
  node bin/logideal-transport.js whoami [--data <dir>]
  node bin/logideal-transport.js probe [--relay <wss://...>]

Data dir defaults to --data > LOGIDEAL_DATA > ./data.
The invite contains only a public key, a mailbox id and relay URLs. No secrets.`);
};

const code = (n) => `exit ${n}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const dataRoot = resolve(flag('data') ?? process.env.LOGIDEAL_DATA ?? 'data');
const identityPath = join(dataRoot, 'transport', 'identity.json');

function loadIdentity() {
  if (!existsSync(identityPath)) throw new Error(`no transport identity at ${identityPath}; run "invite" first`);
  return importTransportIdentity(JSON.parse(readFileSync(identityPath, 'utf8')));
}

function ensureIdentity() {
  if (existsSync(identityPath)) return loadIdentity();
  const identity = createTransportIdentity();
  mkdirSync(join(dataRoot, 'transport'), { recursive: true });
  writeFileSync(identityPath, JSON.stringify({ ...exportTransportIdentity(identity), createdAt: new Date().toISOString() }, null, 2), { mode: 0o600 });
  return identity;
}

function savedRelays() {
  if (!existsSync(identityPath)) return [];
  try {
    const saved = JSON.parse(readFileSync(identityPath, 'utf8'));
    return Array.isArray(saved.relays) ? saved.relays.map(String).filter(Boolean) : [];
  } catch {
    return [];
  }
}

function rememberRelays(relays) {
  if (!existsSync(identityPath)) return;
  try {
    const saved = JSON.parse(readFileSync(identityPath, 'utf8'));
    saved.relays = [...new Set(relays.map(String).filter(Boolean))];
    writeFileSync(identityPath, JSON.stringify(saved, null, 2), { mode: 0o600 });
  } catch { /* identity stays usable even if the note cannot be updated */ }
}

function parseInvite(text) {
  const raw = String(text ?? '').trim().replace(/^logideal-nostr:\s*/i, '');
  let obj;
  try { obj = JSON.parse(raw); } catch {
    try { obj = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')); } catch {
      throw new Error('invite is neither JSON nor a base64url invite code');
    }
  }
  if (obj?.v !== 1 || !obj.pub || !obj.mailboxId) throw new Error('invite is missing v/pub/mailboxId');
  return { pub: String(obj.pub), mailboxId: String(obj.mailboxId), relays: Array.isArray(obj.relays) ? obj.relays.map(String) : DEFAULT_RELAYS };
}

function boxSecret(identity) {
  return nostrSecretFromTransport(identity).toString('hex');
}

async function cmdInvite() {
  const identity = ensureIdentity();
  const extra = flags('relay');
  let relays = [...extra];
  let probed = null;
  if (!has('no-probe')) {
    const p = await probeRelays([...new Set([...extra, ...defaultRelays()])], 3000);
    probed = p.results;
    relays = [...extra, ...p.working];
  }
  if (relays.length === 0) relays = defaultRelays();
  relays = [...new Set(relays)].filter(Boolean);
  rememberRelays(relays);
  const invite = { v: 1, pub: identity.pub, mailboxId: identity.mailboxId, relays };
  const encoded = Buffer.from(JSON.stringify(invite)).toString('base64url');
  console.log(`transport identity: ${identity.mailboxId}`);
  console.log(`relays: ${relays.join(', ')}`);
  if (probed) {
    for (const r of probed) console.log(`  ${r.error ? 'x' : 'o'} ${r.relay}${r.error ? ` (${r.error})` : ''}`);
  }
  console.log('');
  console.log('give this whole line to the sender:');
  console.log(`logideal-nostr:${encoded}`);
}

function defaultRelays() {
  return [...DEFAULT_RELAYS];
}

async function cmdSend() {
  const to = flag('to');
  if (!to) throw new Error('send needs --to <invite>');
  const invite = parseInvite(to);
  const identity = ensureIdentity();
  const at = new Date().toISOString();
  let payload;
  const text = flag('text');
  const file = flag('file');
  if (text != null) {
    payload = { v: 1, kind: 'text', text: String(text), at };
  } else if (file) {
    const path = resolve(file);
    const bytes = readFileSync(path);
    payload = {
      v: 1, kind: 'file', name: basename(path), size: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'),
      contentBase64: bytes.toString('base64'), at,
    };
  } else {
    throw new Error('send needs --text or --file');
  }
  const plaintext = Buffer.from(JSON.stringify(payload));
  if (plaintext.length > NOSTR_MAX_BOX_BYTES - 512) {
    throw new Error(`payload is ${plaintext.length} bytes; the Nostr channel moves at most ${NOSTR_MAX_BOX_BYTES} (small packages only)`);
  }
  const box = sealBox(transportPublicFromB64(invite.pub), plaintext, invite.mailboxId);
  const out = await sendBox({
    channel: nostrChannel(invite.mailboxId, invite.relays),
    secret: boxSecret(identity),
    box,
  });
  console.log(`sent ${plaintext.length} bytes to ${invite.mailboxId}`);
  console.log(`event: ${out.ref}`);
  console.log(`relays: ${invite.relays.join(', ')}`);
}

async function cmdInbox() {
  const identity = loadIdentity();
  const waitSec = Math.max(0, Number(flag('wait') ?? 0) || 0);
  const outDir = resolve(flag('out') ?? 'received');
  const asJson = has('json');
  const after = Number(flag('after') ?? 0) || 0;
  const saved = savedRelays();
  const relays = [...new Set([...flags('relay'), ...(saved.length ? saved : defaultRelays())])];
  const channel = nostrChannel(identity.mailboxId, relays);

  const seen = new Set();
  const got = [];
  let skipped = 0;
  const deadline = Date.now() + waitSec * 1000;
  for (;;) {
    const { messages, skipped: badBoxes } = await receiveBoxes({ channel, secret: boxSecret(identity), after });
    skipped += badBoxes.length;
    for (const m of messages) {
      if (seen.has(m.ref)) continue;
      seen.add(m.ref);
      let payload;
      try { payload = JSON.parse(openBox(identity, m.box, identity.mailboxId).toString('utf8')); } catch { skipped += 1; continue; }
      if (!payload || payload.v !== 1) { skipped += 1; continue; }
      const item = { from: m.ref, at: m.at ?? payload.at, ...payload };
      if (payload.kind === 'file') {
        const name = basename(String(payload.name ?? 'file.bin'));
        mkdirSync(outDir, { recursive: true });
        const path = join(outDir, name);
        const bytes = Buffer.from(String(payload.contentBase64 ?? ''), 'base64');
        const sha = createHash('sha256').update(bytes).digest('hex');
        if (payload.sha256 && payload.sha256 !== sha) { skipped += 1; continue; }
        writeFileSync(path, bytes);
        item.savedTo = path;
        item.size = bytes.length;
        delete item.contentBase64;
      }
      got.push(item);
    }
    if (got.length > 0 || Date.now() >= deadline) break;
    await sleep(3000);
  }

  if (asJson) {
    console.log(JSON.stringify({ mailboxId: identity.mailboxId, messages: got, skipped }, null, 2));
  } else {
    for (const m of got) {
      if (m.kind === 'text') console.log(`[text] ${m.text}`);
      else if (m.kind === 'file') console.log(`[file] ${m.name} ${m.size} bytes -> ${m.savedTo}`);
      else console.log(`[${m.kind}] ${JSON.stringify(m)}`);
    }
    if (got.length === 0) console.log('no messages yet');
    if (skipped) console.log(`skipped ${skipped} box(es) that did not open for this identity`);
  }
  if (got.length === 0) process.exit(2);
}

async function cmdWhoami() {
  const identity = ensureIdentity();
  console.log(JSON.stringify({ pub: identity.pub, mailboxId: identity.mailboxId, identityPath }, null, 2));
}

async function cmdProbe() {
  const relays = [...new Set([...flags('relay'), ...defaultRelays()])];
  const p = await probeRelays(relays, 4000);
  for (const r of p.results) console.log(`${r.error ? 'x' : 'o'} ${r.relay}${r.error ? ` (${r.error})` : ''}`);
}

try {
  if (cmd === 'invite') await cmdInvite();
  else if (cmd === 'send') await cmdSend();
  else if (cmd === 'inbox') await cmdInbox();
  else if (cmd === 'whoami') await cmdWhoami();
  else if (cmd === 'probe') await cmdProbe();
  else { usage(); process.exit(cmd ? 1 : 0); }
} catch (e) {
  console.error(`error: ${String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300)}`);
  process.exit(1);
}
