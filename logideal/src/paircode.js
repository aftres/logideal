// One-line invite tokens. Nothing inside the signed cards changes:
//   logideal-pair:v1:<deflate+base64url(pair-card JSON)>
//   logideal-task:v1:<deflate+base64url({v:1, dealId, pair:pair-card, hero?})>
// The task token bundles the poster's existing pair card with the deal id, so
// one paste/scan pairs the right wallets and the poster's software can push
// that deal card automatically. Card, envelope, signatures and verification
// stay byte-for-byte the same and are still checked by core peer rules.
import { deflateRawSync, inflateRawSync } from 'node:zlib';

export const PAIR_TOKEN_PREFIX = 'logideal-pair:v1:';
export const TASK_TOKEN_PREFIX = 'logideal-task:v1:';
const BODY_RE = /^[A-Za-z0-9_-]+$/;

function cleanText(input) {
  let s = String(input ?? '').trim();
  // Tolerate a token/card pasted inside a Markdown code fence or backticks.
  const fence = s.match(/^```[a-zA-Z0-9_-]*\s*\n?([\s\S]*?)\n?```$/);
  if (fence) s = fence[1].trim();
  if (s.length >= 2 && s.startsWith('`') && s.endsWith('`')) s = s.slice(1, -1).trim();
  return s;
}

function packToken(prefix, json) {
  const body = deflateRawSync(Buffer.from(json, 'utf8'), { level: 9 }).toString('base64url');
  return prefix + body;
}

function unpackToken(prefix, s, label) {
  const body = s.slice(prefix.length).replace(/\s+/g, '');
  if (!body || !BODY_RE.test(body)) throw new Error(`${label} token has invalid characters`);
  try {
    return JSON.parse(inflateRawSync(Buffer.from(body, 'base64url')).toString('utf8'));
  } catch {
    throw new Error(`${label} token could not be decoded (copy it again, or paste the full card JSON)`);
  }
}

function normalizeCardObject(card) {
  let obj = card;
  if (typeof card === 'string') {
    const s = cleanText(card);
    if (s.toLowerCase().startsWith(PAIR_TOKEN_PREFIX)) {
      // A pair token nested inside the task token is expanded once.
      const inner = unpackToken(PAIR_TOKEN_PREFIX, s, 'pair invite');
      if (!inner || typeof inner !== 'object' || Array.isArray(inner) || inner.type !== 'pair-card') {
        throw new Error(`pair invite token is not a pair-card (got ${inner?.type ?? 'unknown'})`);
      }
      obj = inner;
    } else {
      try { obj = JSON.parse(s); } catch { throw new Error('pair-card is not valid JSON'); }
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('pair-card must be an object');
  if (obj.type !== 'pair-card') throw new Error(`expected a pair-card, got ${obj.type ?? 'unknown'}`);
  return obj;
}

export function encodePairToken(card) {
  let json;
  if (typeof card === 'string') {
    if (cleanText(card).toLowerCase().startsWith(PAIR_TOKEN_PREFIX)) return cleanText(card);
    const parsed = JSON.parse(card);
    json = JSON.stringify(parsed);
  } else if (card && typeof card === 'object') {
    json = JSON.stringify(card);
  } else {
    throw new Error('pair token needs a pair-card object or JSON string');
  }
  return packToken(PAIR_TOKEN_PREFIX, json);
}

export function isPairToken(input) {
  return typeof input === 'string' && cleanText(input).toLowerCase().startsWith(PAIR_TOKEN_PREFIX);
}

// Accept: token string, legacy card JSON string, or parsed card object.
// Returns { card, source }. The card still has to pass addPeerFromCard().
export function decodePairInput(input) {
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    return { card: input, source: 'object' };
  }
  if (typeof input !== 'string') throw new Error('pair card must be a JSON string, an invite token, or an object');
  const s = cleanText(input);
  if (!s) throw new Error('pair card is empty');
  if (s.toLowerCase().startsWith(PAIR_TOKEN_PREFIX)) {
    const obj = unpackToken(PAIR_TOKEN_PREFIX, s, 'pair invite');
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('pair invite token does not contain a card');
    if (obj.type !== 'pair-card') throw new Error(`pair invite token is not a pair-card (got ${obj.type ?? 'unknown'})`);
    return { card: obj, source: 'token' };
  }
  return { card: s, source: 'json' };
}

// Build the combined task token from the poster's pair card and the deal id.
// `pair` accepts a pair-card object, pair-card JSON, or an existing pair token.
export function encodeTaskToken({ dealId, pair, hero = null } = {}) {
  const id = String(dealId ?? '').trim();
  if (!id) throw new Error('task token needs a dealId');
  const card = normalizeCardObject(pair);
  const payload = { v: 1, dealId: id, pair: card };
  if (hero != null && String(hero).trim()) payload.hero = String(hero).trim();
  return packToken(TASK_TOKEN_PREFIX, JSON.stringify(payload));
}

export function isTaskToken(input) {
  return typeof input === 'string' && cleanText(input).toLowerCase().startsWith(TASK_TOKEN_PREFIX);
}

// Returns { dealId, id, card, pairToken, client, hero, source:'task-token' }.
// The pair card still has to pass addPeerFromCard() and the deal card still
// has to arrive through the normal signed channel.
export function decodeTaskInput(input) {
  if (typeof input !== 'string') throw new Error('task code must be a text token');
  const s = cleanText(input);
  if (!s) throw new Error('task code is empty');
  if (!s.toLowerCase().startsWith(TASK_TOKEN_PREFIX)) throw new Error('not a LogiDeal task code');
  const obj = unpackToken(TASK_TOKEN_PREFIX, s, 'task');
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('task code does not contain a task payload');
  if (obj.v !== 1) throw new Error(`task code version is not supported (got ${obj.v ?? 'unknown'})`);
  const dealId = String(obj.dealId ?? '').trim();
  if (!dealId) throw new Error('task code has no deal id');
  const card = normalizeCardObject(obj.pair);
  const client = String(card?.payload?.walletId ?? '').trim() || null;
  const hero = obj.hero != null && String(obj.hero).trim() ? String(obj.hero).trim() : null;
  return { dealId, id: dealId, card, pairToken: encodePairToken(card), client, hero, source: 'task-token' };
}
