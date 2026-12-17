// Nostr 小包裹通道：BIP-340 签名、事件格式、身份派生、尺寸上限，以及可选的真实中继往返。
// 联网用例默认跳过（公共中继会变、会慢）；要跑就设 LOGIDEAL_NOSTR_LIVE=1。
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getPublicKey, schnorrSign, schnorrVerify } from '../src/nostr/secp256k1.js';
import { eventId, nostrSecretFromTransport, signEvent, verifyEvent } from '../src/nostr/event.js';
import { createTransportIdentity, exportTransportIdentity, importTransportIdentity, openBox, sealBox } from '../src/transport.js';
import {
  NOSTR_MAX_BOX_BYTES, listTransports, nostrChannel, receiveBoxes, sendBox,
} from '../src/transports.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-nostr-'));
const hex = (buf) => Buffer.from(buf).toString('hex');

// ===== 1. BIP-340 官方测试向量 0（seckey=3, msg=0, aux=0）=====
// 这是「签名算法写对了没有」的硬证据：错一位，公钥或签名就对不上。
const sk3 = Buffer.from('0000000000000000000000000000000000000000000000000000000000000003', 'hex');
assert.equal(
  hex(getPublicKey(sk3)),
  'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
  'BIP-340 vector 0 public key',
);
const sig0 = schnorrSign(Buffer.alloc(32), sk3, Buffer.alloc(32));
assert.equal(
  hex(sig0),
  'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0',
  'BIP-340 vector 0 signature',
);
assert.equal(schnorrVerify(Buffer.alloc(32), getPublicKey(sk3), sig0), true);
assert.equal(schnorrVerify(Buffer.alloc(32), getPublicKey(sk3), Buffer.alloc(64)), false, 'zero signature is rejected');
const sigFlip = Buffer.from(sig0); sigFlip[63] ^= 1;
assert.equal(schnorrVerify(Buffer.alloc(32), getPublicKey(sk3), sigFlip), false, 'flipped signature is rejected');
assert.equal(schnorrVerify(Buffer.from([1, ...Buffer.alloc(31)]), getPublicKey(sk3), sig0), false, 'wrong message is rejected');

// ===== 2. 事件：id 覆盖全部字段，改任何一个都验不过 =====
const alice = createTransportIdentity();
const bob = createTransportIdentity();
const aSecret = nostrSecretFromTransport(alice);
const ev = signEvent({
  kind: 1,
  tags: [['t', bob.mailboxId], ['client', 'logideal'], [7, 9]],
  content: '口令：correct horse 电池 staple',
  created_at: 1790000000,
}, aSecret);
assert.equal(ev.pubkey, hex(getPublicKey(aSecret)));
assert.equal(ev.id, eventId(ev), 'event id is the hash of the serialized event');
assert.equal(verifyEvent(ev), true);
assert.equal(verifyEvent({ ...ev, content: 'tampered' }), false);
assert.equal(verifyEvent({ ...ev, created_at: ev.created_at + 1 }), false);
assert.equal(verifyEvent({ ...ev, tags: [['t', 'other']] }), false);
assert.equal(verifyEvent({ ...ev, sig: '00'.repeat(64) }), false);
assert.deepEqual(ev.tags[2], ['7', '9'], 'tag values are strings on the wire (NIP-01)');

// ===== 3. 传输身份：可存盘、换机不丢邮筒；Nostr 键是派生的，不是新秘密 =====
const saved = exportTransportIdentity(bob);
assert.match(saved.privateKeyPem, /BEGIN PRIVATE KEY/);
const bob2 = importTransportIdentity(saved);
assert.equal(bob2.mailboxId, bob.mailboxId, 'mailbox id survives save/load');
assert.equal(hex(nostrSecretFromTransport(bob2)), hex(nostrSecretFromTransport(bob)), 'nostr key is derived deterministically');
assert.match(hex(nostrSecretFromTransport(bob)), /^[0-9a-f]{64}$/);
assert.notEqual(hex(nostrSecretFromTransport(bob)), hex(nostrSecretFromTransport(alice)), 'different machines get different keys');
assert.notEqual(hex(nostrSecretFromTransport(bob)), hex(saved.privateKeyPem), 'the nostr key is not the transport private key itself');
assert.throws(() => importTransportIdentity({ ...saved, pub: alice.pub }), /does not match/);

// ===== 4. 通道契约：内置三条，Nostr 自报 40 KB，超限在本地拒绝 =====
assert.deepEqual(listTransports().map((t) => t.name).sort(), ['folder', 'nostr', 'relay']);
const cap = listTransports().find((t) => t.name === 'nostr').capabilities;
assert.equal(cap.maxBytes, NOSTR_MAX_BOX_BYTES);
assert.equal(cap.server, 'community', 'the relay is somebody else\'s machine, not ours');
await assert.rejects(
  () => sendBox({
    channel: nostrChannel('x'.repeat(22)),
    secret: hex(nostrSecretFromTransport(alice)),
    box: Buffer.alloc(NOSTR_MAX_BOX_BYTES + 1),
  }),
  /at most 40\.0 KB.*need the relay|shared folder/,
  'an oversized package is stopped before it reaches the network',
);
await assert.rejects(
  () => sendBox({ channel: nostrChannel('x'.repeat(22)), secret: 'not-a-key', box: Buffer.alloc(8) }),
  /32-byte hex secret key/,
  'a malformed signing key is refused',
);

// ===== 5. CLI：身份落盘、邀请码只含公开信息 =====
const cli = join(fileURLToPath(new URL('..', import.meta.url)), 'bin', 'logideal-transport.js');
const dataDir = join(root, 'cli');
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 60_000 });
const who = run('whoami', '--data', dataDir);
assert.equal(who.status, 0, who.stderr);
const whoJson = JSON.parse(who.stdout);
assert.match(whoJson.pub, /^[A-Za-z0-9_-]{43}$/, 'transport public key is base64url Ed25519');
assert.match(whoJson.mailboxId, /^[A-Za-z0-9_-]{22}$/, 'mailbox id is 16 bytes, base64url');
assert.ok(existsSync(join(dataDir, 'transport', 'identity.json')));
assert.equal(JSON.parse(readFileSync(join(dataDir, 'transport', 'identity.json'), 'utf8')).mailboxId, whoJson.mailboxId);
const inv = run('invite', '--data', dataDir, '--no-probe');
assert.equal(inv.status, 0, inv.stderr);
const inviteLine = inv.stdout.split(/\r?\n/).find((l) => l.startsWith('logideal-nostr:'));
assert.ok(inviteLine, 'invite prints a copyable code');
const invite = JSON.parse(Buffer.from(inviteLine.slice('logideal-nostr:'.length), 'base64url').toString('utf8'));
assert.equal(invite.v, 1);
assert.equal(invite.pub, whoJson.pub);
assert.equal(invite.mailboxId, whoJson.mailboxId);
assert.ok(Array.isArray(invite.relays) && invite.relays.length > 0);
assert.ok(!JSON.stringify(invite).includes('PRIVATE'), 'the invite never carries a private key');

// ===== 6. 可选：真实公共中继往返（密码级的小包裹）=====
if (process.env.LOGIDEAL_NOSTR_LIVE === '1') {
  const text = `口令-${Math.random().toString(36).slice(2, 10)}`;
  const tag = bob.mailboxId;
  const box = sealBox(bob.publicKey, Buffer.from(text), tag);
  assert.ok(box.length < NOSTR_MAX_BOX_BYTES);
  const sent = await sendBox({
    channel: nostrChannel(tag, invite.relays),
    secret: hex(nostrSecretFromTransport(alice)),
    box,
  });
  assert.match(sent.ref, /^[0-9a-f]{64}$/);
  let opened = null;
  for (let i = 0; i < 10 && opened == null; i += 1) {
    const { messages } = await receiveBoxes({ channel: nostrChannel(tag, invite.relays), secret: hex(nostrSecretFromTransport(bob)) });
    for (const m of messages) {
      if (m.ref !== sent.ref) continue;
      assert.equal(openBox(bob, m.box, tag).toString('utf8'), text);
      opened = m.ref;
    }
    if (opened == null) await new Promise((r) => setTimeout(r, 2000));
  }
  assert.equal(opened, sent.ref, 'the box came back from the public relay and opened');
  console.log(`  live nostr roundtrip ok: ${sent.ref}`);
}

rmSync(root, { recursive: true, force: true });
console.log('nostr v1 passed (bip340-vector/event-id/tamper/derived-key/invite/limits' + (process.env.LOGIDEAL_NOSTR_LIVE === '1' ? '/live-relay' : '') + ')');
