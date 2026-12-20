// T16.10 pair token: the existing signed pair-card travels as one line.
// Encoding changes nothing inside the card; verification still happens in core.
import { strict as assert } from 'node:assert';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createWallet, makePairCard, addPeerFromCard, readPeers } from '../src/index.js';
import { ensureCourier, courierInvite } from '../src/courier.js';
import {
  encodePairToken, decodePairInput, isPairToken, PAIR_TOKEN_PREFIX,
} from '../src/paircode.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-paircode-'));
try {
  const alice = createWallet(root, 'alice');
  const bob = createWallet(root, 'bob');
  ensureCourier(root);
  const transport = courierInvite(root);
  const cardObj = makePairCard(alice, { transport });
  const cardJson = JSON.stringify(cardObj);

  // 1. Encode -> one single-line token; decode -> exact same card object.
  const token = encodePairToken(cardJson);
  assert.ok(token.startsWith(PAIR_TOKEN_PREFIX), 'token prefix');
  assert.ok(!/\s/.test(token), 'token is one line with no whitespace');
  assert.ok(token.length < 1000, `token stays compact (${token.length})`);
  assert.equal(isPairToken(token), true);
  assert.equal(isPairToken(cardJson), false);
  const dec = decodePairInput(token);
  assert.equal(dec.source, 'token');
  assert.deepEqual(dec.card, cardObj, 'decoded card is byte-for-byte equal in fields');
  assert.equal(JSON.stringify(dec.card), cardJson, 'signature and canonical field order unchanged');

  // 2. Wrapped pastes (code fence, backticks, line breaks) are tolerated.
  assert.equal(decodePairInput('```\n' + token + '\n```').source, 'token');
  assert.equal(decodePairInput('`' + token + '`').source, 'token');
  assert.equal(decodePairInput('  ' + token.slice(0, 30) + '\n' + token.slice(30) + '  ').source, 'token');

  // 3. Legacy JSON string and parsed object still work.
  const fromJson = decodePairInput(' ' + cardJson + ' ');
  assert.equal(fromJson.source, 'json');
  assert.equal(fromJson.card, cardJson);
  const fromObj = decodePairInput(cardObj);
  assert.equal(fromObj.source, 'object');
  assert.equal(fromObj.card, cardObj);

  // 4. The decoded card still passes the normal peer verification path.
  const added = addPeerFromCard(bob, dec.card);
  assert.equal(added.walletId, alice.walletId);
  assert.equal(readPeers(bob)[alice.walletId].transport?.mailboxId, cardObj.payload.transport.mailboxId);

  // 5. Corrupt / wrong payloads fail loudly instead of importing something.
  const body = token.slice(PAIR_TOKEN_PREFIX.length);
  const broken = body.slice(0, 20) + (body[20] === 'A' ? 'B' : 'A') + body.slice(21);
  assert.throws(() => decodePairInput(PAIR_TOKEN_PREFIX + broken), /could not be decoded/);
  assert.throws(() => decodePairInput(token + '!'), /invalid characters/);
  assert.throws(() => decodePairInput(''), /empty/);
  assert.throws(() => decodePairInput(123), /must be a JSON string/);
  // A non-token string is handed to the normal card parser, which rejects non-JSON.
  assert.equal(decodePairInput('not-json').source, 'json');
  assert.throws(() => addPeerFromCard(bob, 'not-json'), /Unexpected|JSON/i);
  const notPair = encodePairToken(JSON.stringify({ type: 'deal-card', payload: {} }));
  assert.throws(() => decodePairInput(notPair), /not a pair-card/);

  console.log('paircode OK');
} finally {
  rmSync(root, { recursive: true, force: true });
}
