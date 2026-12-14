#!/usr/bin/env node
// LogiDeal v0.1 CLI — start API server
// 数据目录优先级（T10.6）：--data <dir> > LOGIDEAL_DATA env > 'data'（与 bin/logideal-mcp.js 同语义）
// 缺省路径必须有兜底，否则 startApi({}) 的 root=undefined 会在 wallet.js walletsDir 直接崩（实测双击 start.bat 复现）
// T13 Step 2：--crypto <path> 加载外接加密模块（ESM，导出 register({registerCrypto,...}) 或默认函数，
// 返回要激活的算法名）；选择写入 data/config.json 的 crypto 字段。加载失败 = 一句人话 + 退出，绝不静默降级。
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import {
  startApi, readLocalConfig, DEFAULT_CRYPTO, registerCrypto, getCrypto, listCryptos, setActiveCrypto,
  loadTransportPlugin, loadConfiguredTransportPlugin,
} from '../src/index.js';
import { registerBtcReadonly } from '../src/plugins/btc-readonly.js';
import { registerBtcCoinRail } from '../src/plugins/btc-coin-rail.js';

// §10 第 3 步：只读观察者是可选插件。设置 LOGIDEAL_NO_BTC=1 即完全不加载（核心不受影响）。
if (!process.env.LOGIDEAL_NO_BTC) {
  try { registerBtcReadonly(); } catch (e) { console.error(`[logideal] BTC readonly plugin not loaded: ${e.message}`); }
  // §10 第 4 步：2-of-2 币类轨道依赖只读观察者；观察者没加载成功时它自己会在用时明确拒绝。
  try { registerBtcCoinRail(); } catch (e) { console.error(`[logideal] BTC coin rail not loaded: ${e.message}`); }
}

const argv = process.argv.slice(2);
const arg = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
};

const oneLine = (e) => String(e?.message || e).replace(/\s+/g, ' ').trim().slice(0, 200);
const die = (msg) => { console.error(`[logideal] ${msg}`); process.exit(1); };

const port = Number(process.env.PORT || 8787);
const root = arg('data') ? resolve(arg('data')) : (process.env.LOGIDEAL_DATA || 'data');

// 持久化当前算法选择（merge，不覆盖 config.json 里的 AI 配置）
function persistCrypto(name) {
  mkdirSync(root, { recursive: true });
  const p = join(root, 'config.json');
  let cur = {};
  if (existsSync(p)) {
    try { cur = JSON.parse(readFileSync(p, 'utf8')) || {}; } catch { cur = {}; }
  }
  writeFileSync(p, JSON.stringify({ ...cur, crypto: name }, null, 2));
}

const cryptoPath = arg('crypto');
if (cryptoPath) {
  let chosen;
  try {
    const mod = await import(pathToFileURL(resolve(cryptoPath)).href);
    const fn = mod.register ?? mod.default;
    if (typeof fn !== 'function') throw new Error('模块必须导出 register 函数（或默认导出函数）');
    chosen = await fn({ registerCrypto, getCrypto, listCryptos, DEFAULT_CRYPTO });
    if (chosen && typeof chosen === 'object') chosen = chosen.name ?? chosen.crypto;
    chosen = String(chosen ?? '').trim();
    if (!chosen) throw new Error('register 函数必须返回要激活的算法名');
    getCrypto(chosen); // 返回的名字必须已在当前进程注册
  } catch (e) {
    die(`加密模块加载失败：${oneLine(e)}`);
  }
  setActiveCrypto(chosen);
  persistCrypto(chosen);
} else {
  const wanted = String(readLocalConfig(root).crypto ?? '').trim();
  if (wanted && wanted !== DEFAULT_CRYPTO) {
    die(`数据目录要求加密算法「${wanted}」，但本次启动未提供 --crypto <模块路径>；为避免静默降级已停止启动`);
  }
  setActiveCrypto(wanted || DEFAULT_CRYPTO);
}

// 传输通道插件（T16.x）：--transport <path> 优先，否则读 config.json 的 transportPlugin。
// 通道是可选的（不配也能用导出/导入卡片），所以加载失败只报一句，不拦启动；但绝不装作加载成功。
{
  const transportPath = arg('transport');
  try {
    if (transportPath) await loadTransportPlugin(transportPath);
    else await loadConfiguredTransportPlugin(root);
  } catch (e) {
    console.error(`[logideal] 传输通道插件没加载：${oneLine(e)}`);
  }
}

startApi({ port, root });
