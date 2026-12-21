// D-46 文件客观识别 —— 只认容器，不认「它值多少钱」
// 这里钉死四件事：
//   1) 真实 MIME 看 magic bytes，扩展名说了不算（伪造 .png 的文本仍是文本）；
//   2) 摘要只含公开事实（mime/size/宽高/哈希），明文字节永不出现在 store/卡片；
//   3) 缩略图是派生预览，必须绑定自己的哈希与尺寸，且不能就是原件；
//   4) 语义（「这是《星空》」）只能是签名声明，永远不是已核实事实。
import { strict as assert } from 'node:assert';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createWallet, DealStore, postQuest,
  identifyBuffer, identifyFile, normalizeClaim, inspectPreview,
} from '../src/index.js';
import { validate } from '../schema/index.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-identify-'));
let checks = 0;
const check = async (name, fn) => {
  await fn();
  checks += 1;
  console.log(`ok ${checks} - ${name}`);
};

// ===== fixtures：手搓最小合法容器头（不依赖任何图片库）=====
const png = (width, height, tail = Buffer.alloc(0)) => {
  const b = Buffer.alloc(24);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(b, 0);
  b.writeUInt32BE(13, 8);
  b.write('IHDR', 12, 'ascii');
  b.writeUInt32BE(width, 16);
  b.writeUInt32BE(height, 20);
  return Buffer.concat([b, tail]);
};
const gif = (width, height) => {
  const b = Buffer.alloc(10);
  b.write('GIF89a', 0, 'ascii');
  b.writeUInt16LE(width, 6);
  b.writeUInt16LE(height, 8);
  return b;
};
const jpeg = (width, height) => {
  const b = Buffer.alloc(48);
  b[0] = 0xff; b[1] = 0xd8; // SOI
  b[2] = 0xff; b[3] = 0xe0; // APP0
  b.writeUInt16BE(16, 4);   // segment length = 16 → 下一个 marker 在 2+2+16 = 20
  b[20] = 0xff; b[21] = 0xc0; // SOF0
  b.writeUInt16BE(17, 22);
  b[24] = 8;                // precision
  b.writeUInt16BE(height, 25);
  b.writeUInt16BE(width, 27);
  return b;
};
const webp = (width, height) => {
  const b = Buffer.alloc(32);
  b.write('RIFF', 0, 'ascii');
  b.writeUInt32LE(24, 4);
  b.write('WEBP', 8, 'ascii');
  b.write('VP8X', 12, 'ascii');
  const w = width - 1;
  const h = height - 1;
  b[24] = w & 0xff; b[25] = (w >> 8) & 0xff; b[26] = (w >> 16) & 0xff;
  b[27] = h & 0xff; b[28] = (h >> 8) & 0xff; b[29] = (h >> 16) & 0xff;
  return b;
};

try {
  // ===== 1. 容器层：magic 说话 =====
  await check('png magic wins even when the caller calls it a zip', () => {
    const info = identifyBuffer(png(640, 480, Buffer.from('payload')));
    assert.equal(info.mime, 'image/png');
    assert.equal(info.mimeFrom, 'magic');
    assert.deepEqual(info.image, { width: 640, height: 480 });
    assert.equal(info.size, 24 + 7);
  });

  await check('gif / jpeg / webp sizes are parsed from their headers', () => {
    assert.deepEqual(identifyBuffer(gif(12, 34)).image, { width: 12, height: 34 });
    assert.deepEqual(identifyBuffer(jpeg(768, 512)).image, { width: 768, height: 512 });
    assert.deepEqual(identifyBuffer(webp(1920, 1080)).image, { width: 1920, height: 1080 });
    assert.equal(identifyBuffer(jpeg(768, 512)).mime, 'image/jpeg');
    assert.equal(identifyBuffer(webp(1920, 1080)).mime, 'image/webp');
  });

  await check('a text file named .png is still text (extension never decides)', () => {
    const info = identifyBuffer(Buffer.from('hello, this is not a png\n'));
    assert.equal(info.mime, 'text/plain');
    assert.equal(info.mimeFrom, 'text');
    assert.equal(info.image, null);
    assert.equal(info.ext, 'txt');
  });

  await check('JSON is recognized by structure, not by the .json name', () => {
    const info = identifyBuffer(Buffer.from('{"name":"starry night","price":"1"}'));
    assert.equal(info.mime, 'application/json');
    assert.equal(info.mimeFrom, 'structure');
  });

  await check('archives, pdf, mp4 and unknown bytes stay honest', () => {
    assert.equal(identifyBuffer(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00])).mime, 'application/zip');
    assert.equal(identifyBuffer(Buffer.from('%PDF-1.7\n')).mime, 'application/pdf');
    const mp4 = Buffer.alloc(24);
    mp4.write('ftyp', 4, 'ascii');
    assert.equal(identifyBuffer(mp4).mime, 'video/mp4');
    assert.equal(identifyBuffer(Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04, 0x05])).mime, 'application/octet-stream');
    assert.equal(identifyBuffer(Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04, 0x05])).mimeFrom, 'fallback');
  });

  await check('empty file is octet-stream with size 0 (no guessing)', () => {
    const info = identifyBuffer(Buffer.alloc(0));
    assert.equal(info.mime, 'application/octet-stream');
    assert.equal(info.size, 0);
    assert.equal(info.image, null);
  });

  // ===== 2. 只读文件头，但大小必须是整份文件 =====
  const bigPath = join(root, 'big.png');
  writeFileSync(bigPath, Buffer.concat([png(800, 600), Buffer.alloc(3 * 1024 * 1024)]));
  await check('identifyFile reports the whole size while parsing only the head', () => {
    const info = identifyFile(bigPath);
    assert.equal(info.mime, 'image/png');
    assert.deepEqual(info.image, { width: 800, height: 600 });
    assert.equal(info.size, 3 * 1024 * 1024 + 24);
  });

  // ===== 3. 缩略图：派生预览，不是原件 =====
  await check('preview must be a real image and is bound to the original', () => {
    const src = 'a'.repeat(64);
    const p = inspectPreview(png(64, 48), src);
    assert.equal(p.mime, 'image/png');
    assert.equal(p.derived, true);
    assert.equal(p.width, 64);
    assert.equal(p.height, 48);
    assert.match(p.sha256, /^[0-9a-f]{64}$/);
    assert.equal(p.sourceSha256, src, 'preview must be pinned to the original hash');
    assert.throws(() => inspectPreview(Buffer.from('not an image'), src), /must be a real image/);
    assert.throws(() => inspectPreview(png(1, 1)), /sourceSha256/, 'preview without the original hash is refused');
    assert.throws(() => inspectPreview(png(1, 1), 'not-a-hash'), /sourceSha256/);
  });

  await check('preview larger than 256KB is refused instead of truncated', () => {
    // 缩略图要随卡片走，所以上限压到 256KB（base64 后约 340KB）；绝不截断后冒充完整预览。
    assert.throws(() => inspectPreview(Buffer.alloc(256 * 1024 + 1)), /too large/);
  });

  // ===== 4. 语义声明：形状可校验，事实不可伪造 =====
  await check('claim is trimmed, limited to name/category, and never invented', () => {
    assert.deepEqual(normalizeClaim({ name: '  《星空》 ', category: 'artwork' }), { name: '《星空》', category: 'artwork' });
    assert.equal(normalizeClaim(null), null);
    assert.equal(normalizeClaim({}), null);
    assert.equal(normalizeClaim({ name: '   ' }), null);
    assert.throws(() => normalizeClaim('《星空》'), /must be an object/);
    assert.throws(() => normalizeClaim([]), /must be an object/);
    assert.throws(() => normalizeClaim({ author: 'Van Gogh' }), /not allowed/);
    assert.throws(() => normalizeClaim({ name: 'x'.repeat(201) }), /too long/);
    assert.throws(() => normalizeClaim({ category: 42 }), /must be a string/);
  });

  // ===== 5. 接上挂单：摘要进单与卡片，明文不落盘 =====
  const alice = createWallet(root, 'alice');
  const store = new DealStore(alice.dir);

  const assetPath = join(root, 'starry-night.png');
  const secret = 'PNG-SECRET-PLAINTEXT-MARKER';
  writeFileSync(assetPath, png(1024, 768, Buffer.from(secret)));
  const previewPath = join(root, 'thumb.png');
  writeFileSync(previewPath, png(128, 96, Buffer.from('thumb')));
  const deal = await postQuest(store, {
    client: alice.walletId,
    title: '客观识别测试',
    filePath: assetPath,
    faceValue: '1 幅画',
    terms: '预览与原件一致即放行',
    previewPath,
    claim: { name: '《星空》', category: 'artwork' },
    signer: alice,
  });
  await check('postQuest records a public summary and a signed claim', () => {
    assert.equal(deal.asset.mime, 'image/png');
    assert.equal(deal.asset.mimeFrom, 'magic');
    assert.deepEqual(deal.asset.image, { width: 1024, height: 768 });
    assert.equal(deal.asset.preview.derived, true);
    assert.equal(deal.asset.preview.width, 128);
    assert.equal(deal.asset.preview.sourceSha256, deal.asset.sha256, 'preview is pinned to this exact original');
    assert.equal(deal.asset.preview.dataB64, readFileSync(previewPath).toString('base64'), 'the thumbnail bytes travel with the summary');
    assert.deepEqual(deal.asset.claim, { name: '《星空》', category: 'artwork' });
  });

  await check('the plaintext never reaches store.json (only the summary does)', () => {
    const disk = readFileSync(join(alice.dir, 'store.json'), 'utf8');
    assert.ok(!disk.includes(secret), 'plaintext leaked into store.json');
    assert.ok(disk.includes(deal.asset.sha256), 'sha256 summary should be public');
    assert.ok(disk.includes('image/png'), 'true MIME should be public');
  });

  const { makeDealCard } = await import('../src/peer.js');
  const card = makeDealCard(alice, deal).payload;
  await check('the deal card carries the summary but never ref/crypto/plaintext', () => {
    assert.equal(card.asset.mime, 'image/png');
    assert.deepEqual(card.asset.image, { width: 1024, height: 768 });
    assert.deepEqual(card.asset.claim, { name: '《星空》', category: 'artwork' });
    assert.equal(card.asset.preview.width, 128);
    assert.equal(card.asset.preview.dataB64, readFileSync(previewPath).toString('base64'));
    assert.equal(card.asset.ref, undefined);
    assert.equal(card.asset.keyRef, undefined, 'T16.0: the local key ref never leaves this machine');
    // T16.0: new deals publish the algorithm and the public commitments, but never the key or plaintext.
    assert.equal(card.asset.crypto, 'aes-256-gcm');
    assert.match(card.asset.keyCommit, /^[0-9a-f]{64}$/);
    assert.match(card.asset.ciphertextSha256, /^[0-9a-f]{64}$/);
    assert.ok(!JSON.stringify(card).includes(secret));
    const v = validate('deal-card', card);
    assert.ok(v.ok, `deal-card with D-46 fields should validate: ${v.errors.join('; ')}`);
  });

  // ===== 6. 非法输入在落盘前就被拒：不留半张单、不留孤儿密文 =====
  const escrowDir = join(alice.dir, 'escrow');
  const escrowBefore = readdirSync(escrowDir).length;
  const dealsBefore = Object.keys(store.deals).length;

  await check('a preview equal to the original is refused before anything is written', async () => {
    await assert.rejects(
      () => postQuest(store, {
        client: alice.walletId, title: 'x', filePath: assetPath,
        faceValue: '1', previewPath: assetPath, signer: alice,
      }),
      /preview cannot be the asset itself/,
    );
    assert.equal(Object.keys(store.deals).length, dealsBefore, 'no half deal');
    assert.equal(readdirSync(escrowDir).length, escrowBefore, 'no orphan ciphertext');
  });

  await check('a bad claim is refused before anything is written', async () => {
    await assert.rejects(
      () => postQuest(store, {
        client: alice.walletId, title: 'x', filePath: assetPath,
        faceValue: '1', claim: { author: 'Van Gogh' }, signer: alice,
      }),
      /not allowed/,
    );
    assert.equal(Object.keys(store.deals).length, dealsBefore, 'no half deal');
    assert.equal(readdirSync(escrowDir).length, escrowBefore, 'no orphan ciphertext');
  });

  // ===== 7. 端到端：伪造扩展名在真实挂单里也骗不过去 =====
  const fakePath = join(root, 'invoice.png');
  writeFileSync(fakePath, Buffer.from('this is a plain text invoice pretending to be a png'));
  const fake = await postQuest(store, {
    client: alice.walletId, title: '伪造扩展名', filePath: fakePath,
    faceValue: '1', signer: alice,
  });
  await check('a .png full of text is posted as text/plain, with no image size', () => {
    assert.equal(fake.asset.name, 'invoice.png'); // 名字照实保留
    assert.equal(fake.asset.mime, 'text/plain');  // 但类型是识别出来的
    assert.equal(fake.asset.image, null);
  });

  // ===== 8. base64 模式与路径模式给出一致的事实 =====
  const bytes = png(320, 200);
  const viaMemory = await postQuest(store, {
    client: alice.walletId, title: '内存字节', contentBuffer: bytes, filename: 'memory.png',
    faceValue: '1', signer: alice,
  });
  await check('contentBase64 mode identifies the same bytes the same way', () => {
    assert.equal(viaMemory.asset.mime, 'image/png');
    assert.deepEqual(viaMemory.asset.image, { width: 320, height: 200 });
    assert.equal(viaMemory.asset.size, bytes.length);
  });

  // 收尾：测试目录整棵删掉（含钱包/密钥/密文）
} finally {
  rmSync(root, { recursive: true, force: true });
}

console.log(`identify: ${checks} checks passed`);
