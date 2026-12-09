#!/usr/bin/env node
// LogiDeal v0.1 MCP 入口 — start stdio JSON-RPC server（docs/MCP-SPEC.md）
// 用法：node bin/logideal-mcp.js [--data <dir>] [--x402-endpoint <url>]
import { resolve } from 'node:path';
import { startMcp } from '../src/index.js';
import { registerBtcReadonly } from '../src/plugins/btc-readonly.js';
import { registerBtcCoinRail } from '../src/plugins/btc-coin-rail.js';

// §10 第 3 步：只读观察者是可选插件。设置 LOGIDEAL_NO_BTC=1 即完全不加载（核心不受影响）。
if (!process.env.LOGIDEAL_NO_BTC) {
  try { registerBtcReadonly(); } catch (e) { console.error(`[logideal-mcp] BTC readonly plugin not loaded: ${e.message}`); }
  try { registerBtcCoinRail(); } catch (e) { console.error(`[logideal-mcp] BTC coin rail not loaded: ${e.message}`); }
}

const argv = process.argv.slice(2);
const arg = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
};

startMcp({
  root: arg('data') ? resolve(arg('data')) : 'data', // 缺省 = './data'（相对当前工作目录，与 REST 同一套；缺省必须有兜底）
  x402Endpoint: arg('x402-endpoint'), // v0.1 预留位，不实现（MCP-SPEC §5）
});
