// LogiDeal schema v0 test — run directly: node test/schema.js (zero deps, node:assert only)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { SCHEMAS, validate, canonicalize } from '../schema/index.js';
import { finalizeRecord } from '../src/index.js';

const here = dirname(fileURLToPath(import.meta.url));
let cases = 0;

// fixtures
const HEX16 = (ch) => ch.repeat(16); // 16-char lowercase hex = real walletId (sha256 first 16 chars)
const HEX64 = (ch) => ch.repeat(64); // 64-char lowercase hex = sha256 of the escrowed file
const SIG = `${'A'.repeat(86)}==`; // 88-char bare base64 (Ed25519 signature shape, NO "ed25519:" prefix)
const ISO = '2026-12-01T00:00:00.000Z';

// 1) the 5 schema files are valid JSON and carry $id / $schema
const SCHEMA_IDS = {
  envelope: 'logideal/envelope@1', // D-45：协议 1 的信封（旧 envelope@0 = 旧版本，不允许交易）
  'deal-card': 'logideal/deal-card@0',
  'evidence-card': 'logideal/evidence-card@0',
  verdict: 'logideal/verdict@0',
  record: 'logideal/record@0',
};
for (const name of ['envelope', 'deal-card', 'evidence-card', 'verdict', 'record']) {
  const raw = readFileSync(join(here, '..', 'schema', `${name}.schema.json`), 'utf8');
  const s = JSON.parse(raw); // throws on invalid JSON
  assert.equal(s.$id, SCHEMA_IDS[name]);
  assert.equal(s.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.equal(SCHEMAS[name].$id, s.$id);
  cases++;
}

// 2) a real record built by src/index.js buildRecord() must validate
{
  const deal = {
    id: 'deal_test_001',
    title: 'draw a logo',
    client: HEX16('a'),
    hero: HEX16('b'),
    designatedHero: null,
    asset: { kind: 'file', name: 'escrow.bin', sha256: HEX64('c'), size: 128, ref: 'cipher.bin' },
    faceValue: '100 coins',
    terms: 'deliver the logo file',
    timeoutSec: 3600,
    connector: null,
    test: false,
    proto: 1,
    appVersion: '0.2.0',
    verdict: { outcome: 'release', ratio: 1, reason: 'evidence fulfilled the terms', amlFlags: [], at: ISO },
  };
  // buildRecord() 是中间态（缺 settleConfirmedSig/real/realLabel）；
  // 真正入库、被哈希、被出示的是 finalizeRecord() 的结果，所以校验后者。
  finalizeRecord(deal, {});
  const rec = deal.record;
  const r = validate('record', rec);
  assert.ok(r.ok, `record should validate: ${r.errors.join('; ')}`);
  cases++;
}

// 2b) D-56 deadline record: new fields validate, invalid reviewSec is rejected
{
  const deal = {
    id: 'deal_test_001d',
    title: 'deadline deal',
    client: HEX16('a'),
    hero: HEX16('b'),
    designatedHero: null,
    asset: { kind: 'file', name: 'escrow.bin', sha256: HEX64('c'), size: 128, ref: 'cipher.bin' },
    faceValue: '100 coins',
    terms: 'deliver on time',
    timeoutSec: 3600,
    deadlines: {
      acceptBy: '2026-12-02T00:00:00.000Z',
      deliverBy: '2026-12-03T00:00:00.000Z',
      reviewSec: 172800,
      objectionSec: 86400,
      deliveryGraceSec: 86400,
      autoConfirm: true,
    },
    acceptedAt: ISO,
    delivery: { at: ISO, by: HEX16('b'), note: 'done' },
    review: { startedAt: ISO, deadline: '2026-12-03T00:00:00.000Z', objection: null },
    connector: null,
    test: false,
    proto: 1,
    appVersion: '0.2.1',
    verdict: { outcome: 'release', ratio: 1, reason: 'delivered', amlFlags: [], at: ISO, autoConfirmed: true },
  };
  finalizeRecord(deal, {});
  const rec = deal.record;
  assert.ok(validate('record', rec).ok, `deadline record should validate: ${validate('record', rec).errors.join('; ')}`);
  assert.equal(rec.deadlines.reviewSec, 172800);
  assert.equal(rec.autoConfirmed, true);
  cases++;
  const bad = JSON.parse(JSON.stringify(rec));
  bad.deadlines.reviewSec = 99999999;
  assert.ok(!validate('record', bad).ok, 'reviewSec above 7 days is rejected');
  cases++;
  const zero = JSON.parse(JSON.stringify(rec));
  zero.deadlines.reviewSec = 0;
  assert.ok(validate('record', zero).ok, 'reviewSec 0 (immediate release) is accepted');
  cases++;
  const neg = JSON.parse(JSON.stringify(rec));
  neg.deadlines.reviewSec = -1;
  assert.ok(!validate('record', neg).ok, 'negative reviewSec is rejected');
  cases++;
}

// 2b2) v0.2.9 authorityRevocations record: revocation entries validate; malformed entries fail
{
  const deal = {
    id: 'deal_test_001r',
    title: 'revoked agent deal',
    client: HEX16('a'),
    hero: HEX16('b'),
    designatedHero: null,
    asset: { kind: 'file', name: 'escrow.bin', sha256: HEX64('c'), size: 128, ref: 'cipher.bin' },
    faceValue: '100 coins',
    terms: 'deliver the logo file',
    timeoutSec: 3600,
    connector: null,
    test: false,
    proto: 1,
    appVersion: '0.2.9',
    acceptedAt: ISO,
    authorityRevocations: [
      {
        at: ISO,
        by: HEX16('a'),
        agent: HEX16('b'),
        principal: 'hero',
        reason: 'owner revoked the entrusted agent',
        authorityRecordRef: 'caar:test-revocation',
      },
    ],
    verdict: { outcome: 'refund', ratio: 0, reason: 'authority revoked', amlFlags: [], at: ISO },
  };
  finalizeRecord(deal, {});
  const rec = deal.record;
  assert.ok(Array.isArray(rec.authorityRevocations) && rec.authorityRevocations.length === 1, 'record carries active revocations');
  const okRec = validate('record', rec);
  assert.ok(okRec.ok, `record with authorityRevocations should validate: ${okRec.errors.join('; ')}`);
  cases++;
  const badRec = JSON.parse(JSON.stringify(rec));
  badRec.authorityRevocations[0].by = 'not-a-wallet-id';
  assert.ok(!validate('record', badRec).ok, 'malformed revocation by is rejected');
  cases++;
  const extra = JSON.parse(JSON.stringify(rec));
  extra.authorityRevocations[0].unexpected = true;
  assert.ok(!validate('record', extra).ok, 'unknown revocation field is rejected');
  cases++;
  const noRev = JSON.parse(JSON.stringify(rec));
  delete noRev.authorityRevocations;
  assert.ok(validate('record', noRev).ok, 'records without authorityRevocations still validate');
  cases++;
}

// 2c) D-56 deadline deal-card: new optional block validates; bad values fail
{
  const card = {
    id: 'deal_test_001d',
    title: 'deadline deal',
    client: HEX16('a'),
    designatedHero: null,
    terms: 'deliver on time',
    faceValue: '100 coins',
    timeoutSec: 3600,
    deadlines: {
      acceptBy: '2026-12-02T00:00:00.000Z',
      deliverBy: '2026-12-03T00:00:00.000Z',
      reviewSec: 172800,
      objectionSec: 86400,
      deliveryGraceSec: 86400,
      autoConfirm: true,
    },
    asset: { kind: 'file', name: 'escrow.bin', sha256: HEX64('c'), size: 128 },
    test: false,
    connector: null,
    createdAt: ISO,
  };
  assert.ok(validate('deal-card', card).ok);
  cases++;
  const bad = JSON.parse(JSON.stringify(card));
  bad.deadlines.objectionSec = 99999999;
  assert.ok(!validate('deal-card', bad).ok, 'objectionSec above 3 days is rejected');
  cases++;
}

// 3) JUDGE_V2-shaped verdict (all five checks match) passes; checks.attribution = 'reported' fails
{
  const v = {
    outcome: 'release',
    ratio: 1,
    reason: 'all proposition checks match',
    amlFlags: [],
    proposition: 'hero delivered the exact file named in the terms',
    checks: { subject: 'match', attribution: 'match', form: 'match', negation: 'match', time: 'match' },
  };
  assert.ok(validate('verdict', v).ok);
  cases++;
  const bad = JSON.parse(JSON.stringify(v));
  bad.checks.attribution = 'reported';
  assert.ok(!validate('verdict', bad).ok);
  cases++;
}

// 4) deal-card rejects asset.ref and contentBase64
{
  const card = {
    id: 'deal_test_001',
    title: 'draw a logo',
    client: HEX16('a'),
    designatedHero: null,
    terms: '',
    faceValue: '100 coins',
    timeoutSec: 3600,
    asset: { kind: 'file', name: 'escrow.bin', sha256: HEX64('c'), size: 128 },
    test: false,
    connector: null,
    createdAt: ISO,
  };
  assert.ok(validate('deal-card', card).ok);
  cases++;
  const withRef = JSON.parse(JSON.stringify(card));
  withRef.asset.ref = 'cipher.bin';
  assert.ok(!validate('deal-card', withRef).ok);
  cases++;
  const withB64 = JSON.parse(JSON.stringify(card));
  withB64.contentBase64 = 'QUJD';
  assert.ok(!validate('deal-card', withB64).ok);
  cases++;
}

// 5) envelope: missing sig fails; "ed25519:"-prefixed sig fails; old/new protocol is visible
{
  const env = {
    schema: 'logideal/envelope@1',
    proto: 1,
    core: '0.2.0',
    type: 'deal-card',
    from: HEX16('a'),
    at: ISO,
    payload: { id: 'deal_test_001' },
    sig: SIG,
  };
  assert.ok(validate('envelope', env).ok);
  cases++;
  for (const key of ['proto', 'core', 'schema', 'sig']) {
    const broken = JSON.parse(JSON.stringify(env));
    delete broken[key];
    assert.ok(!validate('envelope', broken).ok, `envelope without ${key} must fail`);
    cases++;
  }
  const old = JSON.parse(JSON.stringify(env));
  old.schema = 'logideal/envelope@0';
  assert.ok(!validate('envelope', old).ok, 'old envelope schema is not valid under protocol 1');
  const noSig = JSON.parse(JSON.stringify(env));
  delete noSig.sig;
  assert.ok(!validate('envelope', noSig).ok);
  cases++;
  const prefixed = JSON.parse(JSON.stringify(env));
  prefixed.sig = `ed25519:${SIG}`;
  assert.ok(!validate('envelope', prefixed).ok);
  cases++;
}

// 6) canonicalize: code-point key order, compact, idempotent
{
  const c = canonicalize({ b: 1, a: { d: 2, c: 3 } });
  assert.equal(c, '{"a":{"c":3,"d":2},"b":1}');
  assert.equal(canonicalize(JSON.parse(c)), c); // idempotent
  assert.equal(canonicalize({ a: undefined, b: 1 }), '{"b":1}'); // undefined keys dropped
  cases++;
}

// 7) record: settleConfirmedSig / real / realLabel are required (spec §6), not optional extras
{
  const deal = {
    id: 'deal_test_002', title: 't', client: HEX16('a'), hero: HEX16('b'), designatedHero: null,
    asset: { kind: 'file', name: 'f.bin', sha256: HEX64('c'), size: 1, ref: 'f.enc', crypto: 'aes-256-gcm' },
    faceValue: '1', terms: '', timeoutSec: 60, connector: null, test: false,
    proto: 1, appVersion: '0.2.0',
    verdict: { outcome: 'refund', ratio: 0, reason: 'no evidence', amlFlags: [], at: ISO },
  };
  const rec = (finalizeRecord(deal, {}), deal.record);
  assert.ok(validate('record', rec).ok, 'refund record validates too');
  for (const key of ['settleConfirmedSig', 'real', 'realLabel']) {
    const broken = JSON.parse(JSON.stringify(rec));
    delete broken[key];
    assert.ok(!validate('record', broken).ok, `record without ${key} must fail`);
    cases++;
  }
  // 真实 walletId 是 16 位 hex，不是 32/64 位；放宽就会把假数据放进账本
  const wide = JSON.parse(JSON.stringify(rec));
  wide.parties = [HEX64('a'), HEX64('b')];
  assert.ok(!validate('record', wide).ok, '64-char wallet ids must be rejected');
  cases++;
}

// 8) deal-card: timeoutSec 0 is rejected (deal.js requires > 0)
{
  const card = {
    id: 'deal_test_001', title: 't', client: HEX16('a'), designatedHero: null, terms: '',
    faceValue: '1', timeoutSec: 1,
    asset: { kind: 'file', name: 'f.bin', sha256: HEX64('c'), size: 1 },
    test: false, connector: null, createdAt: ISO,
  };
  assert.ok(validate('deal-card', card).ok);
  cases++;
  const zero = JSON.parse(JSON.stringify(card));
  zero.timeoutSec = 0;
  assert.ok(!validate('deal-card', zero).ok, 'timeoutSec 0 must fail');
  cases++;
}

// 9) gated verdict (proposition gate fired) is a valid verdict
{
  const gated = {
    outcome: 'refund', ratio: 0, reason: 'proposition gate: attribution: mismatch',
    amlFlags: [], adjudicator: 'ai', at: ISO,
    checks: { subject: 'match', attribution: 'mismatch', form: 'match', negation: 'match', time: 'match' },
    gate: { original: 'release', failures: ['attribution: mismatch'] },
  };
  assert.ok(validate('verdict', gated).ok);
  cases++;
  const badGate = JSON.parse(JSON.stringify(gated));
  badGate.gate = { original: 'refund', failures: [] };
  assert.ok(!validate('verdict', badGate).ok, 'gate.original may only be release');
  cases++;
}

// 10) T16.0: file-card envelope type and keyCommit/ciphertextSha256 asset commitments validate
{
  const env = {
    schema: 'logideal/envelope@1',
    proto: 1,
    core: '0.2.1',
    type: 'file-card',
    from: HEX16('a'),
    at: ISO,
    payload: { enc: { v: 1 } },
    sig: SIG,
  };
  assert.ok(validate('envelope', env).ok, 'file-card envelope validates');
  cases++;
  const card = {
    id: 'deal_test_fk',
    title: 'filekey deal',
    client: HEX16('a'),
    designatedHero: HEX16('b'),
    terms: '',
    faceValue: '1',
    timeoutSec: 60,
    asset: {
      kind: 'file', name: 'f.bin', sha256: HEX64('c'), size: 10,
      crypto: 'aes-256-gcm', keyCommit: HEX64('d'), ciphertextSha256: HEX64('e'),
    },
    test: false,
    connector: null,
    createdAt: ISO,
  };
  assert.ok(validate('deal-card', card).ok, 'deal-card with T16.0 commitments validates');
  cases++;
}

// 11) revocation-card 类型进入 envelope@1 清单；envelope@0 明确拒绝并提示升级到同一版本
{
  const env = {
    schema: 'logideal/envelope@1',
    proto: 1,
    core: '0.2.9',
    type: 'revocation-card',
    from: HEX16('a'),
    at: ISO,
    payload: { dealId: 'deal_test_rev', by: HEX16('a'), agent: HEX16('b'), principal: 'hero', reason: '' },
    sig: SIG,
  };
  assert.ok(validate('envelope', env).ok, 'revocation-card envelope@1 validates');
  cases++;
  const old = JSON.parse(JSON.stringify(env));
  old.schema = 'logideal/envelope@0';
  assert.ok(!validate('envelope', old).ok, 'revocation-card envelope@0 is rejected');
  cases++;
}

console.log(`✅ schema v0 passed (${cases} cases)`);
