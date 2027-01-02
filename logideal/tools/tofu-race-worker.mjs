// Race worker for test/tofu.js: loads the anchor snapshot BEFORE a common barrier, then inserts
// the same token from two OS processes at once. With the cross-process lock in anchorInsert the
// second process re-reads the fresh state under the lock: a release token gets the same capsule
// (idempotent replay), an invalid token increments the shared attempt counter without loss.
//
// argv: <walletRoot> <anchorDir> <dealId> <startAtMs> <tokenJsonFile>
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadAnchor, anchorInsert } from '../src/tofu3-anchor.js';
import { signingKeyOfPem, signCanonical, tofu3TokenHash, TOFU3_INSERT_TYPE } from '../src/tofu3-protocol.js';

const [root, anchorDir, dealId, startAtRaw, tokenFile] = process.argv.slice(2);
const anchor = loadAnchor(anchorDir);
const blk = JSON.parse(readFileSync(join(root, 'tofu', `${dealId}.json`), 'utf8'));
const cs = signingKeyOfPem(readFileSync(join(root, 'id.key'), 'utf8'));
const token = JSON.parse(readFileSync(tokenFile, 'utf8'));
const startAt = Number(startAtRaw);
while (Date.now() < startAt) {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2); } catch { /* ignore */ }
}

function insert(seq) {
  const rp = {
    v: 3, type: TOFU3_INSERT_TYPE, dealId, handleId: blk.anchor.handleId, seq,
    tokenHash: tofu3TokenHash(token), at: new Date().toISOString(),
  };
  return anchorInsert(anchor, {
    handleId: blk.anchor.handleId, box: blk.box, token,
    requester: { payload: rp, sig: signCanonical(cs.privateKey, rp) },
  });
}

let res = insert(blk.seq ?? 1);
if (res.code === 'stale-seq' && Number.isInteger(res.seq)) res = insert(res.seq);
process.stdout.write(JSON.stringify({
  ok: !!res.ok, code: res.code ?? null, state: res.state ?? null, replay: !!res.replay,
  capsuleCommit: res.capsuleCommit ?? null, hasCapsule: !!res.capsule,
  attempts: res.attempts ?? null, maxAttempts: res.maxAttempts ?? null, seq: res.seq ?? null,
}));
