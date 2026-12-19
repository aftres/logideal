// One-line pair invite token: the existing pair-card JSON, raw-deflated and
// base64url-encoded. This is only a transport wrapper for the card text; the
// card, envelope, signature and verification (addPeerFromCard) are unchanged.
import { deflateRawSync, inflateRawSync } from 'node:zlib';

export const PAIR_TOKEN_PREFIX = 'logideal-pair:v1:';

function cleanText(input) {
  let s = String(input ?? '').trim();
  // Tolerate a token/card pasted inside a Markdown code fence or backticks.
  const fence = s.match(/^```[a-zA-Z0-9_-]*\s*\n?([\s\S]*?)\n?```$/);
  if (fence) s = fence[1].trim();
  if (s.length >= 2 && s.startsWith('`') && s.endsWith('`')) s = s.slice(1, -1).trim();
  return s;
}

export function encodePairToken(card) {
  let json;
  if (typeof card === 'string') {
    const parsed = JSON.parse(card);
    json = JSON.stringify(parsed);
  } else if (card && typeof card === 'object') {
    json = JSON.stringify(card);
  } else {
    throw new Error('pair token needs a pair-card object or JSON string');
  }
  const body = deflateRawSync(Buffer.from(json, 'utf8'), { level: 9 }).toString('base64url');
  return PAIR_TOKEN_PREFIX + body;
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
    const body = s.slice(PAIR_TOKEN_PREFIX.length).replace(/\s+/g, '');
    if (!/^[A-Za-z0-9_-]+$/.test(body)) throw new Error('pair invite token has invalid characters');
    let obj;
    try {
      obj = JSON.parse(inflateRawSync(Buffer.from(body, 'base64url')).toString('utf8'));
    } catch {
      throw new Error('pair invite token could not be decoded (copy it again, or paste the full pair card JSON)');
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('pair invite token does not contain a card');
    if (obj.type !== 'pair-card') throw new Error(`pair invite token is not a pair-card (got ${obj.type ?? 'unknown'})`);
    return { card: obj, source: 'token' };
  }
  return { card: s, source: 'json' };
}
