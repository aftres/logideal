// 传输 v1：盲邮筒 + 外层盒子 + 可插拔通道。
// 这里只证明「管道」和「接口」：两张传输身份、一个真进程中继、一个共享文件夹，
// 不碰卡片、不碰钱包。卡片层面的验签/入库由 test/peer.js 与 test/filekey.js 负责。
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createTransportIdentity, issueToken, verifyToken, sealBox, openBox, MAX_BOX_BYTES,
} from '../src/transport.js';
import {
  registerTransport, getTransport, listTransports, sendBox, receiveBoxes, ackBoxes,
  relayChannel, folderChannel, effectiveTransportSettings, probeRelay, loadTransportPlugin,
} from '../src/transports.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-transport-'));
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const b64u = (s) => Buffer.from(String(s)).toString('base64url');

// ===== 1. 令牌：自证身份，读写分离，过期/篡改都拒 =====
const alice = createTransportIdentity();
const bob = createTransportIdentity();
const bWrite = issueToken(bob, 'write', 3600);
const bRead = issueToken(bob, 'read', 3600);
const aRead = issueToken(alice, 'read', 3600);

assert.equal(verifyToken(bWrite, 'write').mailboxId, bob.mailboxId);
assert.throws(() => verifyToken(bWrite, 'read'), /role/);
assert.throws(() => verifyToken('not-a-token', 'read'), /malformed/);
assert.throws(() => verifyToken(issueToken(bob, 'read', 1), 'read', Math.floor(Date.now() / 1000) + 5), /expired/);
const tampered = JSON.parse(Buffer.from(bWrite, 'base64url').toString());
tampered.exp += 1000;
assert.throws(() => verifyToken(b64u(JSON.stringify(tampered)), 'write'), /signature/);
assert.notEqual(alice.mailboxId, bob.mailboxId, 'mailboxes are per transport key');

// ===== 2. 外层盒子：只能由收件方、只能在原邮筒里打开 =====
const payload = Buffer.from(JSON.stringify({ card: 'deal-card', at: '2026-12-14T00:00:00.000Z' }));
const box = sealBox(bob.publicKey, payload, bob.mailboxId);
assert.deepEqual(openBox(bob, box, bob.mailboxId), payload);
assert.throws(() => openBox(alice, box, bob.mailboxId), /unable|bad|auth|unsupported/i);
assert.throws(() => openBox(bob, box, alice.mailboxId), /unable|bad|auth|unsupported/i);
const flipped = Buffer.from(box);
flipped[flipped.length - 1] ^= 1;
assert.throws(() => openBox(bob, flipped, bob.mailboxId), /unable|bad|auth|unsupported/i);

// ===== 3. 通道注册表：内置两条，重名/残缺实现/未知通道都明确拒绝 =====
assert.deepEqual(listTransports().map((t) => t.name).sort(), ['folder', 'nostr', 'relay']);
assert.throws(() => registerTransport('relay', getTransport('relay')), /already registered/);
assert.throws(() => registerTransport('bad', {}), /must implement/);
assert.throws(() => registerTransport('   ', {}), /non-empty/);
assert.throws(() => getTransport('nope'), /not found/);
await assert.rejects(() => sendBox({ channel: { kind: 'nope' }, secret: 'x', box }), /not found/);
await assert.rejects(() => sendBox({ channel: {}, secret: 'x', box }), /kind/);

// 自定义通道：测试里现注册一条，不动核心（接口够不够用，看这里）
registerTransport('unit-null', {
  label: 'unit null',
  capabilities: () => ({ server: 'none', stored: false, anonymous: true, maxBytes: 0 }),
  async send({ box: b }) { return { ref: `n${b.length}` }; },
  async inbox() { return { messages: [] }; },
  async ack() { return { removed: 0 }; },
});
assert.equal((await sendBox({ channel: { kind: 'unit-null' }, secret: 'x', box })).ref, `n${box.length}`);

// 通道自己报的小限额：大盒子在本地就挡下，并说清楚「换通道」，而不是发到一半失败
registerTransport('tiny-box', {
  label: 'tiny test channel',
  capabilities: () => ({ server: 'none', stored: false, anonymous: true, maxBytes: 4096 }),
  async send({ box: b }) { return { ref: `t${b.length}` }; },
  async inbox() { return { messages: [] }; },
  async ack() { return { removed: 0 }; },
});
assert.equal((await sendBox({ channel: { kind: 'tiny-box' }, secret: 'x', box: Buffer.alloc(1000) })).ref, 't1000');
await assert.rejects(
  () => sendBox({ channel: { kind: 'tiny-box' }, secret: 'x', box: Buffer.alloc(5000) }),
  /at most 4\.0 KB.*need the relay|shared folder/,
  'a channel-level size cap stops big cards early with an actionable message',
);

// ===== 4. 真进程中继（测试时就开一个）：relay 通道全流程 =====
function startRelay(dataDir) {
  const bin = fileURLToPath(new URL('../bin/logideal-relay.js', import.meta.url));
  const child = spawn(process.execPath, [bin], {
    env: { ...process.env, PORT: '0', HOST: '127.0.0.1', RELAY_DATA: dataDir, RELAY_TTL_DAYS: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return new Promise((resolve, reject) => {
    let buf = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill();
      reject(new Error(`relay did not start in time: ${buf.trim()}`));
    }, 10_000);
    const stop = () => new Promise((done) => {
      if (child.exitCode != null) return done();
      child.once('exit', () => done());
      child.kill();
    });
    const scan = () => {
      if (settled) return;
      const m = buf.match(/listening on (http:\/\/[^\s]+)/);
      if (!m) return;
      settled = true;
      clearTimeout(timer);
      resolve({ url: m[1], stop });
    };
    child.stdout.on('data', (d) => { buf += String(d); scan(); });
    child.stderr.on('data', (d) => { buf += String(d); });
    child.once('exit', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`relay exited early (${code}): ${buf.trim()}`));
    });
  });
}

const relayData = join(root, 'relay-data');
const relay = await startRelay(relayData);
const channel = relayChannel(relay.url, bob.mailboxId);

assert.deepEqual(await probeRelay(relay.url), { ok: true, relay: 'logideal-relay/1', note: 'opaque boxes only' });
assert.equal((await probeRelay('http://127.0.0.1:9', 800)).ok, false, 'probe reports a dead relay instead of hanging');

let r = await sendBox({ channel, secret: bWrite, box });
assert.equal(r.transport, 'relay');
assert.equal(r.ref, '1');
assert.equal(r.duplicate, false);

// 传输层幂等：同一个盒子重复投递不重复占位
r = await sendBox({ channel, secret: bWrite, box });
assert.equal(r.duplicate, true);
assert.equal(r.ref, '1');

// 写令牌不能读、读令牌不能写、没令牌直接拒
await assert.rejects(() => receiveBoxes({ channel, secret: bWrite }), /403/);
await assert.rejects(() => sendBox({ channel, secret: bRead, box }), /403/);
await assert.rejects(() => receiveBoxes({ channel, secret: '' }), /needs a transport token/);

// 别人的读令牌只能看到自己（空的）邮筒，越权拿不到这条消息
assert.equal((await receiveBoxes({ channel, secret: aRead })).messages.length, 0);

const got = await receiveBoxes({ channel, secret: bRead });
assert.equal(got.messages.length, 1);
assert.equal(got.messages[0].ref, '1');
assert.equal(got.messages[0].sha256, sha256(box), 'adapter recomputes the blob hash instead of trusting the relay');
assert.deepEqual(openBox(bob, got.messages[0].box, bob.mailboxId), payload);

const acked = await ackBoxes({ channel, secret: bRead, refs: [got.messages[0].ref, '999', 'abc'] });
assert.equal(acked.removed, 1);
assert.equal((await receiveBoxes({ channel, secret: bRead })).messages.length, 0);

// 尺寸：恰好 8 MB 能过，多 1 字节在本地就拒（别把 8 MB 丢到公网上再失败）
const maxBox = Buffer.alloc(MAX_BOX_BYTES, 0x41);
r = await sendBox({ channel, secret: bWrite, box: maxBox });
assert.equal(r.ref, '2');
await ackBoxes({ channel, secret: bRead, refs: [r.ref] });
await assert.rejects(() => sendBox({ channel, secret: bWrite, box: Buffer.alloc(MAX_BOX_BYTES + 1) }), /limit/);

// 绕过适配器直接打中继：超限请求必须拿到 413，不是被悄悄截断
{
  const res = await fetch(`${relay.url}/push`, {
    method: 'POST',
    headers: { 'x-logideal-token': bWrite, 'content-type': 'application/octet-stream' },
    body: Buffer.alloc(MAX_BOX_BYTES + 1024, 0x42),
  });
  assert.equal(res.status, 413);
  await res.arrayBuffer();
}

await relay.stop();

// ===== 5. folder 通道：不需要服务器，不认的名字一律不碰 =====
const folder = join(root, 'shared-folder');
mkdirSync(folder, { recursive: true });
writeFileSync(join(folder, 'notes.txt'), 'not a box');
writeFileSync(join(folder, 'deadbeef.box'), 'short name, not sha256');
const fch = folderChannel(folder);

const f1 = await sendBox({ channel: fch, secret: null, box });
assert.match(f1.ref, /^[0-9a-f]{64}\.box$/);
assert.equal(f1.duplicate, false);
const f1again = await sendBox({ channel: fch, secret: null, box });
assert.equal(f1again.duplicate, true, 'same bytes ⇒ same filename ⇒ idempotent');
assert.equal(readFileSync(join(folder, f1.ref)).length, box.length);

const fin = await receiveBoxes({ channel: fch, secret: null });
assert.equal(fin.messages.length, 1, 'only *.box with a full sha256 name is treated as a box');
assert.deepEqual(openBox(bob, fin.messages[0].box, bob.mailboxId), payload);
const fack = await ackBoxes({ channel: fch, secret: null, refs: [fin.messages[0].ref, '../evil.box', 'notes.txt'] });
assert.equal(fack.removed, 1, 'ack removes only real box names');
assert.ok(existsSync(join(folder, 'notes.txt')), 'ack never deletes unrelated files');
assert.equal((await receiveBoxes({ channel: fch, secret: null })).messages.length, 0);

// 一个超限文件不该拖垮整条收件箱：列进 skipped，其余照常收
const oversizeName = `${'0'.repeat(64)}.box`;
writeFileSync(join(folder, oversizeName), Buffer.alloc(MAX_BOX_BYTES + 1, 0x43));
const finOversize = await receiveBoxes({ channel: fch, secret: null });
assert.equal(finOversize.messages.length, 0);
assert.equal(finOversize.skipped.length, 1);
assert.match(finOversize.skipped[0].error, /limit/);
assert.match(finOversize.skipped[0].ref, /^0{64}\.box$/);
rmSync(join(folder, oversizeName));

// ===== 6. 自定义通道 = 一个文件：加载插件后自动出现在清单里 =====
const pluginPath = join(root, 'my-transport.mjs');
writeFileSync(pluginPath, [
  'export default ({ registerTransport }) => registerTransport("file-plugin", {',
  '  label: "file plugin",',
  '  capabilities: () => ({ server: "none", stored: false, anonymous: true, maxBytes: 0 }),',
  '  async send() { return { ref: "plugin-ref" }; },',
  '  async inbox() { return { messages: [] }; },',
  '  async ack() { return { removed: 0 }; },',
  '});',
  '',
].join('\n'));
assert.equal(await loadTransportPlugin(pluginPath), 'file-plugin');
assert.ok(listTransports().some((t) => t.name === 'file-plugin'), 'plugin channel is listed');
assert.equal((await sendBox({ channel: { kind: 'file-plugin' }, secret: null, box })).ref, 'plugin-ref');
await assert.rejects(() => loadTransportPlugin(join(root, 'missing.mjs')), /not found/);

const lazyPlugin = join(root, 'lazy-plugin.mjs');
writeFileSync(lazyPlugin, 'export default () => {};\n');
await assert.rejects(() => loadTransportPlugin(lazyPlugin), /must return the channel name/);

// ===== 7. 配置：跟 AI 那套一样，env > config.json =====
const cfgRoot = join(root, 'cfg');
mkdirSync(cfgRoot, { recursive: true });
writeFileSync(join(cfgRoot, 'config.json'), JSON.stringify({ relayUrl: 'http://cfg.example', transportPlugin: 'C:/x.js' }));
assert.deepEqual(effectiveTransportSettings(cfgRoot, {}), { relayUrl: 'http://cfg.example', transportPlugin: 'C:/x.js' });
assert.equal(effectiveTransportSettings(cfgRoot, { LOGIDEAL_RELAY_URL: ' http://env.example ' }).relayUrl, 'http://env.example');
assert.equal(effectiveTransportSettings(cfgRoot, { LOGIDEAL_RELAY_URL: '   ' }).relayUrl, 'http://cfg.example', 'blank env falls back to config');
assert.deepEqual(effectiveTransportSettings(join(root, 'nope'), {}), { relayUrl: '', transportPlugin: '' }, 'missing config = not configured');

rmSync(root, { recursive: true, force: true });
console.log('transport v1 passed (tokens/roles/expiry/tamper/box-binding/registry/relay-process/dup/pull/ack/403/size/folder/plugin/config)');
