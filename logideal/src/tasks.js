// Task-code arming + automatic deal delivery (v0.2.6).
//
// A task code carries the poster's ordinary pair card plus one deal id. When
// the poster creates the code, that deal is "armed" in the poster's wallet
// directory. As soon as the hero's pair card reaches this machine (either a
// brand new peer or a re-sent pair card), the armed deal card is pushed to
// that peer automatically — encrypted to the hero wallet, signed and built by
// peer.js exactly like a manually exported deal card. Nothing in the card,
// envelope, record or signature format changes.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { addPeerFromCard, importDealCard, makeDealCard, makePairCard, readPeers } from './peer.js';
import { courierInvite, pushCardToPeer } from './courier.js';

const armedPath = (wallet) => join(wallet.dir, 'armed.json');

export function readArmed(wallet) {
  try {
    if (!existsSync(armedPath(wallet))) return { deals: {} };
    const raw = JSON.parse(readFileSync(armedPath(wallet), 'utf8'));
    const deals = raw && typeof raw === 'object' && raw.deals && typeof raw.deals === 'object' ? raw.deals : {};
    return { deals };
  } catch {
    return { deals: {} };
  }
}

function writeArmed(wallet, data) {
  mkdirSync(wallet.dir, { recursive: true });
  writeFileSync(armedPath(wallet), JSON.stringify({ deals: data.deals }, null, 2));
}

export function armDeal(wallet, dealId) {
  const data = readArmed(wallet);
  const now = new Date().toISOString();
  data.deals[dealId] = { armedAt: now, deliveredTo: null, deliveredAt: null, lastError: null };
  writeArmed(wallet, data);
  return data.deals[dealId];
}

export function disarmDeal(wallet, dealId) {
  const data = readArmed(wallet);
  if (!(dealId in data.deals)) return false;
  delete data.deals[dealId];
  writeArmed(wallet, data);
  return true;
}

export function armedSummary(wallet) {
  return Object.entries(readArmed(wallet).deals).map(([dealId, r]) => ({ dealId, ...r }));
}

// Push at most one armed, undelivered deal to `peerId` — the newest eligible
// one. One poster pair card is shared by every task code from that wallet, so
// when several deals sit armed at once the most recently created code wins;
// older armed deals stay pending for the next pairing or a manual resend.
export async function dispatchArmedDeals({ root, host = null, wallet, store, peerId }) {
  const peer = String(peerId ?? '').trim();
  if (!peer) return [];
  const data = readArmed(wallet);
  const candidates = Object.entries(data.deals)
    .filter(([, r]) => r && !r.deliveredTo)
    .sort((a, b) => String(b[1].armedAt).localeCompare(String(a[1].armedAt)));
  if (!candidates.length) return [];

  for (const [dealId, rec] of candidates) {
    let deal = null;
    try { deal = store.get(dealId); } catch { deal = null; }
    if (!deal || deal.client !== wallet.walletId || deal.state !== 'posted') {
      // Deal is gone, already accepted, or was never posted here: stop arming it.
      data.deals[dealId] = { ...rec, deliveredTo: 'closed', closedAt: new Date().toISOString() };
      writeArmed(wallet, data);
      continue;
    }
    if (deal.designatedHero && deal.designatedHero !== peer) continue;

    let card;
    try {
      card = makeDealCard(wallet, deal, { to: peer });
    } catch (e) {
      data.deals[dealId] = { ...rec, lastError: String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300) };
      writeArmed(wallet, data);
      return [{ walletId: wallet.walletId, dealId, delivered: false, error: data.deals[dealId].lastError }];
    }

    // Same machine: deliver straight into the peer wallet's store (still
    // verified through importDealCard after registering our pair card there).
    if (host) {
      let peerSession = null;
      try { peerSession = host.resolve(peer); } catch { peerSession = null; }
      if (peerSession && peerSession.wallet.walletId !== wallet.walletId) {
        try {
          let ownCard = null;
          try { ownCard = makePairCard(wallet, { transport: courierInvite(root) }); } catch { ownCard = null; }
          if (ownCard && !readPeers(peerSession.wallet)[wallet.walletId]) {
            addPeerFromCard(peerSession.wallet, ownCard);
          }
          const r = importDealCard(peerSession.store, peerSession.wallet, card);
          const at = new Date().toISOString();
          data.deals[dealId] = { ...rec, deliveredTo: peer, deliveredAt: at, lastError: null };
          writeArmed(wallet, data);
          return [{
            walletId: wallet.walletId, dealId, delivered: true, local: true,
            peerId: peer, skipped: !!r.skipped,
          }];
        } catch (e) {
          data.deals[dealId] = { ...rec, lastError: String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300) };
          writeArmed(wallet, data);
          return [{ walletId: wallet.walletId, dealId, delivered: false, error: data.deals[dealId].lastError }];
        }
      }
    }

    try {
      const pushed = await pushCardToPeer({ root, wallet, to: peer, card: JSON.stringify(card) });
      const at = new Date().toISOString();
      data.deals[dealId] = { ...rec, deliveredTo: peer, deliveredAt: at, lastError: null };
      writeArmed(wallet, data);
      return [{
        walletId: wallet.walletId, dealId, delivered: true, local: false,
        peerId: peer, ref: pushed?.ref ?? null, transport: pushed?.transport ?? null,
      }];
    } catch (e) {
      data.deals[dealId] = { ...rec, lastError: String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300) };
      writeArmed(wallet, data);
      return [{ walletId: wallet.walletId, dealId, delivered: false, error: data.deals[dealId].lastError }];
    }
  }
  return [];
}

// A pair card reached this machine. Any wallet holding an armed deal gets the
// new peer registered (pair cards are public) and receives its chance to send
// that armed deal. Other wallets are untouched.
export async function dispatchArmedForPeer({ root, host, peerId, peerCard }) {
  const peer = String(peerId ?? '').trim();
  if (!peer || !host) return [];
  const out = [];
  for (const w of host.list()) {
    let session;
    try { session = host.resolve(w.walletId); } catch { continue; }
    const armed = readArmed(session.wallet);
    const pending = Object.values(armed.deals).some((r) => r && !r.deliveredTo);
    if (!pending) continue;
    if (!readPeers(session.wallet)[peer]) {
      try { addPeerFromCard(session.wallet, peerCard); } catch { /* verify failures stay untouched */ }
    }
    if (!readPeers(session.wallet)[peer]) continue;
    try {
      const res = await dispatchArmedDeals({
        root, host, wallet: session.wallet, store: session.store, peerId: peer,
      });
      for (const x of res) out.push(x);
    } catch { /* auto delivery never breaks the inbox import */ }
  }
  return out;
}
