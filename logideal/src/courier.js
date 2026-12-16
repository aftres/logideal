// LogiDeal courier v1 — move signed cards over a pluggable transport.
//
// The courier never signs, edits or re-encrypts a card. It only:
//   - owns a machine transport identity (separate from every wallet key)
//   - reads the recipient's channel from a pair card
//   - seals the card text into an outer box and hands it to a transport
//   - pulls boxes from our own mailboxes, opens them and asks peer.js to import
//
// Transport stays pluggable: src/transports.js is the registry. This file only
// knows the two descriptors we can put in a pair card today (nostr / folder).
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  createTransportIdentity, exportTransportIdentity, importTransportIdentity,
  openBox, sealBox, transportPublicFromB64,
} from './transport.js';
import {
  NOSTR_MAX_BOX_BYTES, ackBoxes, folderChannel, nostrChannel, receiveBoxes, sendBox,
} from './transports.js';
import { nostrSecretFromTransport } from './nostr/event.js';
import { DEFAULT_RELAYS } from './nostr/relay.js';
import { importCard, readPeers } from './peer.js';

const DIR = 'transport';
const FILE = 'identity.json';
const SEEN_KEEP = 5000;

const identityPath = (root) => join(root, DIR, FILE);
const seenPath = (root, walletId) => join(root, DIR, `seen-${walletId}.json`);

function readJson(path, fallback = null) {
  try {
    if (!existsSync(path)) return fallback;
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return fallback;
  }
}

function normalizeRelays(list) {
  const out = [...new Set((Array.isArray(list) ? list : []).map((x) => String(x).trim()).filter(Boolean))];
  return out.length ? out : [...DEFAULT_RELAYS];
}

// Create on first use. Same file the transport CLI already uses, so invite and
// app share one mailbox instead of silently generating a second identity.
export function ensureCourier(root) {
  const path = identityPath(root);
  const saved = readJson(path, null);
  if (saved?.privateKeyPem) {
    const identity = importTransportIdentity(saved);
    return { identity, relays: normalizeRelays(saved.relays), path, created: false, saved };
  }
  const identity = createTransportIdentity();
  const record = {
    ...exportTransportIdentity(identity),
    createdAt: new Date().toISOString(),
    relays: [...DEFAULT_RELAYS],
  };
  mkdirSync(join(root, DIR), { recursive: true });
  writeFileSync(path, JSON.stringify(record, null, 2), { mode: 0o600 });
  return { identity, relays: record.relays, path, created: true, saved: record };
}

export function loadCourier(root) {
  const saved = readJson(identityPath(root), null);
  if (!saved?.privateKeyPem) return null;
  return { identity: importTransportIdentity(saved), relays: normalizeRelays(saved.relays), path: identityPath(root), created: false, saved };
}

export function setCourierRelays(root, relays) {
  const courier = loadCourier(root);
  if (!courier) throw new Error('no transport identity yet; create one first');
  const list = normalizeRelays(relays);
  writeFileSync(courier.path, JSON.stringify({ ...courier.saved, relays: list }, null, 2), { mode: 0o600 });
  return list;
}

// Choose where this machine receives boxes. Nostr is the default (nothing to
// host); folder is for a shared/synced directory (USB stick, OneDrive, LAN
// share). The mailbox id still comes from the machine identity, so a peer's
// sealed box can only open here.
export function setCourierInbox(root, { kind = 'nostr', path: dir = '', relays = null } = {}) {
  const courier = loadCourier(root) || ensureCourier(root);
  const k = String(kind || 'nostr').trim().toLowerCase();
  let inbox;
  if (k === 'nostr') {
    inbox = { kind: 'nostr', relays: normalizeRelays(relays ?? courier.relays) };
  } else if (k === 'folder') {
    const folder = String(dir ?? '').trim();
    if (!folder) throw new Error('folder inbox needs a path');
    inbox = { kind: 'folder', path: folder };
  } else {
    throw new Error(`unsupported inbox kind: ${k} (use nostr or folder)`);
  }
  const saved = { ...courier.saved, inbox };
  writeFileSync(courier.path, JSON.stringify(saved, null, 2), { mode: 0o600 });
  return inbox;
}

function inboxOf(courier) {
  const saved = courier?.saved?.inbox;
  if (saved?.kind === 'folder' && saved.path) return saved;
  return { kind: 'nostr', relays: courier?.relays?.length ? courier.relays : [...DEFAULT_RELAYS] };
}

// Public descriptor put inside a pair card. It contains no private key.
export function courierInvite(root, { extraRelays = [] } = {}) {
  const c = ensureCourier(root);
  const inbox = inboxOf(c);
  if (inbox.kind === 'folder') {
    return { v: 1, kind: 'folder', pub: c.identity.pub, mailboxId: c.identity.mailboxId, path: inbox.path };
  }
  const relays = normalizeRelays([...extraRelays, ...(inbox.relays ?? [])]);
  return { v: 1, kind: 'nostr', pub: c.identity.pub, mailboxId: c.identity.mailboxId, relays };
}

export function inviteLine(invite) {
  const { pub, mailboxId, relays } = invite;
  return `logideal-nostr:${Buffer.from(JSON.stringify({ v: 1, pub, mailboxId, relays })).toString('base64url')}`;
}

export function courierStatus(root, wallet = null) {
  const c = loadCourier(root);
  const out = {
    ready: !!c,
    identity: c ? { pub: c.identity.pub, mailboxId: c.identity.mailboxId } : null,
    relays: c ? c.relays : [],
    inbox: c ? inboxOf(c) : null,
  };
  if (wallet) {
    out.peers = Object.entries(readPeers(wallet)).map(([walletId, p]) => ({
      walletId,
      name: p.name ?? walletId,
      transport: p.transport ?? null,
    }));
  }
  return out;
}

function channelFor(transport) {
  if (transport?.kind === 'nostr') return nostrChannel(transport.mailboxId, transport.relays);
  if (transport?.kind === 'folder') return folderChannel(transport.path);
  throw new Error(`unsupported transport in peer card: ${transport?.kind ?? '(missing)'}`);
}

function secretFor(courier, channel) {
  return channel.kind === 'nostr' ? nostrSecretFromTransport(courier.identity).toString('hex') : '';
}

function defaultInboxChannels(courier) {
  const inbox = inboxOf(courier);
  if (inbox.kind === 'folder') return [folderChannel(inbox.path)];
  return [nostrChannel(courier.identity.mailboxId, inbox.relays ?? courier.relays)];
}

// Push one already-built card to a known peer. The card text is never changed.
export async function pushCardToPeer({ root, wallet, to, card }) {
  const courier = ensureCourier(root);
  const peerId = String(to ?? '').trim();
  if (!peerId) throw new Error('pushCardToPeer needs a recipient wallet id');
  const peer = readPeers(wallet)[peerId];
  if (!peer) throw new Error(`cannot send to ${peerId}: not a recognised peer (import their pair card first)`);
  const transport = peer.transport;
  if (!transport) {
    throw new Error(`cannot send to ${peerId}: their pair card has no channel. Ask them to export a new pair card with the current build.`);
  }
  const text = typeof card === 'string' ? card : JSON.stringify(card);
  const box = sealBox(transportPublicFromB64(transport.pub), Buffer.from(text), transport.mailboxId);
  if (box.length > NOSTR_MAX_BOX_BYTES && transport.kind === 'nostr') {
    throw new Error(`card is ${box.length} bytes; the Nostr channel moves at most ${NOSTR_MAX_BOX_BYTES} (file cards need relay/folder)`);
  }
  const channel = channelFor(transport);
  const out = await sendBox({ channel, secret: secretFor(courier, channel), box });
  return {
    ok: true, to: peerId, transport: transport.kind, bytes: box.length,
    ref: out.ref, duplicate: !!out.duplicate,
  };
}

function readSeen(root, walletId) {
  const list = readJson(seenPath(root, walletId), []);
  return new Set(Array.isArray(list) ? list.map(String) : []);
}

function writeSeen(root, walletId, seen) {
  const list = [...seen].slice(-SEEN_KEEP);
  mkdirSync(join(root, DIR), { recursive: true });
  writeFileSync(seenPath(root, walletId), JSON.stringify(list));
}

// Pull our own mailboxes and import every card that opens and verifies.
// Failed imports stay unseen, so a later pull can retry after the missing
// prerequisite (usually the counterparty's pair card) has arrived.
export async function pullCards({
  root, wallet, store, channels = null, after = 0, seen: seenOverride = null,
}) {
  const courier = loadCourier(root);
  if (!courier) return { imported: [], errors: [], skipped: 0, channels: 0 };
  const targets = channels?.length ? channels : defaultInboxChannels(courier);
  const seen = seenOverride ?? readSeen(root, wallet.walletId);
  const imported = [];
  const errors = [];
  let skipped = 0;
  for (const channel of targets) {
    let out;
    try {
      out = await receiveBoxes({ channel, secret: secretFor(courier, channel), after });
    } catch (e) {
      errors.push({ channel: channel.kind, error: String(e?.message ?? e) });
      continue;
    }
    skipped += out.skipped?.length ?? 0;
    const ackRefs = [];
    for (const m of out.messages) {
      if (seen.has(m.ref)) continue;
      let text;
      try {
        text = openBox(courier.identity, m.box, courier.identity.mailboxId).toString('utf8');
      } catch {
        errors.push({ ref: m.ref, channel: channel.kind, error: 'box did not open for this identity' });
        continue;
      }
      try {
        const result = importCard(store, wallet, text);
        imported.push({ ref: m.ref, ...result });
        seen.add(m.ref);
        ackRefs.push(m.ref);
      } catch (e) {
        errors.push({ ref: m.ref, channel: channel.kind, error: String(e?.message ?? e) });
      }
    }
    if (ackRefs.length) {
      try { await ackBoxes({ channel, secret: secretFor(courier, channel), refs: ackRefs }); } catch { /* best effort */ }
    }
  }
  writeSeen(root, wallet.walletId, seen);
  return { imported, errors, skipped, channels: targets.length };
}

// One pull over every wallet on this machine. Used at startup and by the
// background timer; a card addressed to wallet B simply fails on A and stays
// unseen until B's turn.
export async function pullAllInboxes({ root, host, channels = null, after = 0 }) {
  if (!loadCourier(root)) return { pulled: [], errors: [] };
  const pulled = [];
  const errors = [];
  for (const w of host.list()) {
    try {
      const session = host.resolve(w.walletId);
      const r = await pullCards({ root, wallet: session.wallet, store: session.store, channels, after });
      if (r.imported.length) pulled.push({ walletId: w.walletId, name: w.name, imported: r.imported });
      for (const e of r.errors) errors.push({ walletId: w.walletId, ...e });
    } catch (e) {
      errors.push({ walletId: w.walletId, error: String(e?.message ?? e) });
    }
  }
  return { pulled, errors };
}
