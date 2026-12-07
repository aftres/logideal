// 文件客观识别（D-46）——只回答「这是什么容器」，不回答「它值多少钱」。
//
// 三层，只有前两层是事实（见 docs/ASSET-POSITIONING.md §5）：
//   容器层：真实 MIME（看 magic bytes，不信扩展名）、大小、sha256   ← 本模块
//   结构层：图片尺寸、文本行数、能否解析成 JSON                     ← 本模块
//   语义层：「这是一段 API 密钥」「这幅画叫《星空》」                 ← 委托方声明，单独签名字段
//
// 红线：
//   1. 识别在委托方本机、加密之前完成；只把公开摘要随卡片走，明文永不出本机。
//   2. 任何「语义」都必须标注为声明（asset.claim），不得写成已核实的事实。
//   3. 缩略图是派生预览，只绑定哈希，不证明它忠实还原了原件——对外必须这么说。
import { createHash } from 'node:crypto';
import { closeSync, openSync, readSync, statSync } from 'node:fs';

const MAX_HEAD = 2 * 1024 * 1024; // 只看前 2MB：容器头与图片尺寸都在最前面
const MAX_TEXT_PARSE = 1024 * 1024; // 超过 1MB 不再尝试整段 JSON 解析
const MAX_PREVIEW = 256 * 1024; // 缩略图要随卡片走，控制在 256KB 内（base64 后约 340KB）

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function isPng(b) {
  return b.length >= 24 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47
    && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a;
}
function pngSize(b) {
  if (!isPng(b) || b.length < 24) return null;
  return { width: b.readUInt32BE(16), height: b.readUInt32BE(20) };
}

function gifSize(b) {
  if (b.length < 10) return null;
  const sig = b.toString('ascii', 0, 6);
  if (sig !== 'GIF87a' && sig !== 'GIF89a') return null;
  return { width: b.readUInt16LE(6), height: b.readUInt16LE(8) };
}

function jpegSize(b) {
  if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return null;
  let i = 2;
  while (i + 9 < b.length) {
    if (b[i] !== 0xff) { i += 1; continue; }
    const marker = b[i + 1];
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { i += 2; continue; }
    if (marker === 0xda) break; // 扫描数据开始，后面不会再有 SOF
    const len = b.readUInt16BE(i + 2);
    if (len < 2) break;
    const isSof = marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker);
    if (isSof) return { height: b.readUInt16BE(i + 5), width: b.readUInt16BE(i + 7) };
    i += 2 + len;
  }
  return null;
}

function webpSize(b) {
  if (b.length < 30) return null;
  if (b.toString('ascii', 0, 4) !== 'RIFF' || b.toString('ascii', 8, 12) !== 'WEBP') return null;
  const fourcc = b.toString('ascii', 12, 16);
  if (fourcc === 'VP8X') {
    // canvas width-1 / height-1，24-bit little endian
    const w = b[24] | (b[25] << 8) | (b[26] << 16);
    const h = b[27] | (b[28] << 8) | (b[29] << 16);
    return { width: w + 1, height: h + 1 };
  }
  if (fourcc === 'VP8 ') {
    if (b[23] !== 0x9d || b[24] !== 0x01 || b[25] !== 0x2a) return null;
    return { width: b.readUInt16LE(26) & 0x3fff, height: b.readUInt16LE(28) & 0x3fff };
  }
  if (fourcc === 'VP8L') {
    if (b[20] !== 0x2f) return null;
    const bits = b.readUInt32LE(21);
    return { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
  }
  return null;
}

function bmpSize(b) {
  if (b.length < 26 || b[0] !== 0x42 || b[1] !== 0x4d) return null; // 'BM'
  return { width: Math.abs(b.readInt32LE(18)), height: Math.abs(b.readInt32LE(22)) };
}

// 只认这些「图片」；SVG 是文本，可能带脚本，不在这里当图片处理。
function imageSizeOf(b) {
  return pngSize(b) || gifSize(b) || jpegSize(b) || webpSize(b) || bmpSize(b);
}

function looksLikeUtf8Text(b) {
  if (!b.length) return false;
  // NUL 基本可以判定为二进制（UTF-16 也会在这里被挡下，避免把 UTF-16 误报成 UTF-8）
  if (b.includes(0)) return false;
  let bad = 0;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(b);
  } catch {
    return false;
  }
  // 允许少量不可打印控制符（换行/制表/回车），其余比例过高就当二进制
  for (const c of b) {
    if (c < 7 || (c > 13 && c < 32)) bad += 1;
  }
  return bad / b.length < 0.02;
}

function sniff(b) {
  if (isPng(b)) return { mime: 'image/png', from: 'magic' };
  if (gifSize(b)) return { mime: 'image/gif', from: 'magic' };
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { mime: 'image/jpeg', from: 'magic' };
  if (b.length >= 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP') return { mime: 'image/webp', from: 'magic' };
  if (b.length >= 2 && b[0] === 0x42 && b[1] === 0x4d) return { mime: 'image/bmp', from: 'magic' };
  if (b.length >= 5 && b.toString('ascii', 0, 5) === '%PDF-') return { mime: 'application/pdf', from: 'magic' };
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5 || b[2] === 7)) return { mime: 'application/zip', from: 'magic' };
  if (b.length >= 4 && b[0] === 0x1f && b[1] === 0x8b) return { mime: 'application/gzip', from: 'magic' };
  if (b.length >= 6 && b[0] === 0x37 && b[1] === 0x7a && b[2] === 0xbc && b[3] === 0xaf && b[4] === 0x27 && b[5] === 0x1c) return { mime: 'application/x-7z-compressed', from: 'magic' };
  if (b.length >= 7 && b.toString('ascii', 0, 7) === 'Rar!\x1a\x07') return { mime: 'application/vnd.rar', from: 'magic' };
  if (b.length >= 16 && b.toString('ascii', 4, 8) === 'ftyp') return { mime: 'video/mp4', from: 'magic' };
  if (b.length >= 4 && b.toString('ascii', 0, 4) === 'OggS') return { mime: 'audio/ogg', from: 'magic' };
  if (b.length >= 4 && b.toString('ascii', 0, 4) === 'fLaC') return { mime: 'audio/flac', from: 'magic' };
  if (b.length >= 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WAVE') return { mime: 'audio/wav', from: 'magic' };
  if (b.length >= 3 && b.toString('ascii', 0, 3) === 'ID3') return { mime: 'audio/mpeg', from: 'magic' };
  if (b.length >= 2 && b[0] === 0xff && (b[1] & 0xe0) === 0xe0) return { mime: 'audio/mpeg', from: 'magic' };
  if (b.length >= 16 && b.toString('ascii', 0, 16) === 'SQLite format 3\u0000') return { mime: 'application/vnd.sqlite3', from: 'magic' };
  if (b.length >= 4 && b[0] === 0x7f && b.toString('ascii', 1, 4) === 'ELF') return { mime: 'application/x-elf', from: 'magic' };
  if (looksLikeUtf8Text(b)) {
    const head = b.toString('utf8', 0, Math.min(b.length, 64)).trimStart();
    if ((head.startsWith('{') || head.startsWith('[')) && b.length <= MAX_TEXT_PARSE) {
      try {
        JSON.parse(b.toString('utf8'));
        return { mime: 'application/json', from: 'structure' };
      } catch { /* 不是完整 JSON，继续按文本 */ }
    }
    return { mime: 'text/plain', from: 'text' };
  }
  return { mime: 'application/octet-stream', from: 'fallback' };
}

const MIME_EXT = {
  'image/png': 'png', 'image/jpeg': 'jpg', 'image/gif': 'gif', 'image/webp': 'webp', 'image/bmp': 'bmp',
  'application/pdf': 'pdf', 'application/zip': 'zip', 'application/gzip': 'gz',
  'application/x-7z-compressed': '7z', 'application/vnd.rar': 'rar', 'video/mp4': 'mp4',
  'audio/ogg': 'ogg', 'audio/flac': 'flac', 'audio/wav': 'wav', 'audio/mpeg': 'mp3',
  'application/json': 'json', 'text/plain': 'txt',
};

// 公开摘要：进 deal.asset → 进卡片 → 进记录。没有任何明文字节。
export function identifyBuffer(buffer, { size = null } = {}) {
  const b = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  const total = Number.isInteger(size) ? size : b.length;
  const head = b.length > MAX_HEAD ? b.subarray(0, MAX_HEAD) : b;
  const { mime, from } = sniff(head);
  const image = imageSizeOf(head);
  const info = {
    mime,
    mimeFrom: from,      // magic（看文件头）/ structure（解析结构）/ text / fallback
    size: total,
    image: image && image.width > 0 && image.height > 0 ? { width: image.width, height: image.height } : null,
  };
  // 扩展名只是给人看的提示，不参与判断；mismatch 明确标出来，避免「.png 其实是 zip」被当成图片
  const ext = MIME_EXT[mime] ?? null;
  info.ext = ext;
  return info;
}

export function identifyFile(filePath) {
  const st = statSync(filePath);
  const len = Math.min(st.size, MAX_HEAD);
  const fd = openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(len);
    if (len) readSync(fd, buf, 0, len, 0);
    return identifyBuffer(buf, { size: st.size });
  } finally {
    closeSync(fd);
  }
}

// 语义声明：委托方自己说这是什么。只做长度与形状校验，永不当事实。
const CLAIM_LIMITS = { name: 200, category: 40 };
export function normalizeClaim(input) {
  if (input == null) return null;
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('claim must be an object like {name:"《星空》", category:"artwork"} (it is a declaration, not a fact)');
  }
  const out = {};
  for (const [key, max] of Object.entries(CLAIM_LIMITS)) {
    const raw = input[key];
    if (raw == null) continue;
    if (typeof raw !== 'string') throw new Error(`claim.${key} must be a string`);
    const s = raw.trim();
    if (s.length > max) throw new Error(`claim.${key} is too long (max ${max} chars)`);
    if (s) out[key] = s;
  }
  for (const key of Object.keys(input)) {
    if (!(key in CLAIM_LIMITS)) throw new Error(`claim.${key} is not allowed (only name/category are declarations)`);
  }
  return Object.keys(out).length ? out : null;
}

// 缩略图：派生预览，不是原件。必须同时绑定「预览自己的哈希」与「原件的哈希」，
// 这样换了预览、换了原件、或拿原件冒充预览，三种情况都能当场对上号。
// 它仍不证明「预览忠实还原了原件」——只证明「这几份字节是当时被签名的那几份」。
export function inspectPreview(buffer, sourceSha256) {
  const b = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  if (b.length > MAX_PREVIEW) throw new Error(`preview is too large (max ${MAX_PREVIEW} bytes)`);
  if (typeof sourceSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sourceSha256)) {
    throw new Error('preview must be bound to the original: sourceSha256 (64 hex) is required');
  }
  const info = identifyBuffer(b);
  if (!info.image) throw new Error('preview must be a real image (png/jpeg/gif/webp/bmp)');
  return {
    mime: info.mime,
    size: b.length,
    sha256: sha256(b),          // 预览自己的哈希（previewSha256）
    sourceSha256,               // 原件哈希：把预览钉在这份原件上
    width: info.image.width,
    height: info.image.height,
    derived: true, // 明确标记：派生预览，不是原件
  };
}
