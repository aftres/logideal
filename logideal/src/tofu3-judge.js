// LogiDeal Tofu v3 — adjudicator ("judge") signer.
//
// The verdict token is the ONLY thing the anchor accepts to move a deal sealed -> released.
// Therefore the token must be signed by a key the client machine does NOT hold: in production
// this is LogiDeal's adjudicator service / AI verdict signer (or an independent oracle) whose
// public key the seal pins as `judgePub`. This module is the reference implementation of that
// role: it owns its keypair in its own directory and signs verdict tokens.
//
// PROTOTYPE BOUNDARY (honest): if a deployment runs this judge on the SAME machine under the
// same user as the wallet, the anchor's release condition degrades to "anyone who can call the
// judge" — the single-verdict property then rests on the adjudicator's integrity, not on the
// anchor. The isolation of the judge key is as important as the isolation of the anchor.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { join, resolve } from 'node:path';
import {
  TOFU3_TOKEN_TYPE, TOFU3_SCHEMA, signingKeyOfPem, signCanonical, verifyCanonical, tofu3TokenHash, isIso,
} from './tofu3-protocol.js';

const nowIso = () => new Date().toISOString();

export function createJudge(dir, name = 'judge') {
  if (!dir) throw new Error('createJudge requires a directory');
  const abs = resolve(String(dir));
  mkdirSync(abs, { recursive: true });
  const p = join(abs, 'judge.json');
  if (!existsSync(p)) {
    const ed = generateKeyPairSync('ed25519');
    const privatePem = ed.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const publicPem = ed.publicKey.export({ type: 'spki', format: 'pem' });
    const k = signingKeyOfPem(privatePem);
    const rec = { v: 3, kind: 'tofu3-judge', name: String(name), judgeId: k.id, judgePub: k.publicB64, privatePem, publicPem, createdAt: nowIso() };
    const tmp = `${p}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    writeFileSync(tmp, JSON.stringify(rec, null, 2), { mode: 0o600 });
    renameSync(tmp, p);
  }
  return loadJudge(abs);
}

export function loadJudge(dir) {
  const p = join(resolve(String(dir)), 'judge.json');
  if (!existsSync(p)) throw new Error(`tofu3 judge not found at ${dir}`);
  let rec;
  try { rec = JSON.parse(readFileSync(p, 'utf8')); } catch { throw new Error('tofu3 judge file is not valid JSON'); }
  if (!rec || rec.v !== 3 || rec.kind !== 'tofu3-judge' || !rec.privatePem || !rec.judgeId || !rec.judgePub) throw new Error('tofu3 judge file is invalid');
  const k = signingKeyOfPem(rec.privatePem);
  return {
    judgeId: rec.judgeId, judgePub: rec.judgePub, name: rec.name || 'judge', dir: resolve(String(dir)),
    privateKey: k.privateKey,
    signVerdict(fields) { return judgeSignVerdict(this, fields); },
  };
}

/**
 * Sign a verdict token. `outcome` is 'release' or 'refund'.
 * release requires payee, recipientPub (X25519 of the hero file key) and recordHash.
 */
export function judgeSignVerdict(judge, { dealId, keyCommit, outcome, ratio, reason = '', payee = '', recipientPub = null, recordHash = '', at = null } = {}) {
  if (typeof dealId !== 'string' || !dealId) throw new Error('judgeSignVerdict requires dealId');
  if (typeof keyCommit !== 'string' || !/^[0-9a-f]{64}$/.test(keyCommit)) throw new Error('judgeSignVerdict requires keyCommit');
  if (outcome !== 'release' && outcome !== 'refund') throw new Error('judgeSignVerdict outcome must be release or refund');
  const payload = {
    v: 3, type: 'tofu3-verdict', judgeId: judge.judgeId, dealId, keyCommit, outcome,
    ratio: outcome === 'release' ? (typeof ratio === 'number' && ratio > 0 && ratio <= 1 ? ratio : 1) : 0,
    reason: String(reason ?? '').slice(0, 2000),
    at: at || nowIso(), nonce: randomBytes(16).toString('hex'),
  };
  if (outcome === 'release') {
    payload.payee = String(payee || '');
    payload.recipientPub = recipientPub ? String(recipientPub) : '';
    payload.recordHash = String(recordHash || '');
  }
  const sig = signCanonical(judge.privateKey, payload);
  return { v: 3, type: TOFU3_TOKEN_TYPE, payload, sig };
}

/** Offline token verification under a pinned judge public key (no anchor needed). */
export function verifyVerdictToken(judgePub, token) {
  try {
    if (!token || token.v !== 3 || token.type !== TOFU3_TOKEN_TYPE || !token.payload || typeof token.sig !== 'string') return { ok: false, error: 'malformed-token' };
    if (!verifyCanonical(judgePub, token.payload, token.sig)) return { ok: false, error: 'judge-signature-invalid' };
    if (!isIso(token.payload.at)) return { ok: false, error: 'bad-at' };
    return { ok: true, payload: token.payload, verdictHash: tofu3TokenHash(token) };
  } catch (e) { return { ok: false, error: String(e?.message || e) }; }
}

export const TOFU3_JUDGE_SCHEMA = TOFU3_SCHEMA; // re-export marker (schema constant shared)

/**
 * Prototype deployment hook: resolve the adjudicator signer from LOGIDEAL_TOFU3_JUDGE_DIR when
 * the environment names a judge directory. Returns null when unset (callers then fail closed for
 * tofu release settlements). In production the signer is an external adjudication service; the
 * env var exists so the REST/MCP shells can complete the normal flow locally without hardcoding
 * the judge key into the wallet.
 */
export function judgeFromEnv() {
  const dir = process.env.LOGIDEAL_TOFU3_JUDGE_DIR;
  if (!dir) return null;
  return loadJudge(dir);
}
