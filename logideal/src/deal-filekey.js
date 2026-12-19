// LogiDeal v0.2.2 — 每单一次性 X25519 钥匙（T16.0c）
// 私钥只存在受托方本机 wallet.dir/filekeys/<dealId>.json；deal 里只放公钥 fileKeyPub。
// 这样 deal 镜像到委托方时不会带私钥，争议时受托方可以只公开这一单的私钥（永不动 id.key）。
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { generateX25519Pair, x25519PrivateFromJwk, x25519PublicB64 } from './filekey.js';

function dirOf(wallet) {
  return join(wallet.dir, 'filekeys');
}

function fileOf(wallet, dealId) {
  return join(dirOf(wallet), `${basename(String(dealId))}.json`);
}

export function createDealFileKey(wallet, dealId) {
  const pair = generateX25519Pair();
  const dir = dirOf(wallet);
  mkdirSync(dir, { recursive: true });
  const body = {
    v: 1,
    dealId: String(dealId),
    createdAt: new Date().toISOString(),
    publicKey: pair.publicKey.export({ format: 'jwk' }),
    privateKey: pair.privateKey.export({ format: 'jwk' }),
  };
  writeFileSync(fileOf(wallet, dealId), JSON.stringify(body, null, 2), { mode: 0o600 });
  return pair.publicB64;
}

export function readDealFileKey(wallet, dealId) {
  const p = fileOf(wallet, dealId);
  if (!existsSync(p)) return null;
  const body = JSON.parse(readFileSync(p, 'utf8'));
  return {
    privateKey: x25519PrivateFromJwk(body.privateKey),
    publicKey: body.publicKey,
    publicB64: x25519PublicB64(x25519PrivateFromJwk(body.privateKey)),
  };
}

export function hasDealFileKey(wallet, dealId) {
  return existsSync(fileOf(wallet, dealId));
}
