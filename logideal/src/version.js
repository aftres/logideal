// LogiDeal 版本号唯一来源：package.json —— health / api / openapi / MCP serverInfo 都读这里。
import { readFileSync } from 'node:fs';

export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

// 交易协议版本（D-45）：只要卡片语义、判决规则或记录形状发生**不兼容**变化，就必须 +1。
// 不同协议的机器之间不允许交易——不是提示，是拒绝。旧版本的 bug 不该靠"尽量兼容"带进新单子。
export const PROTO_VERSION = 1;

// 卡片信封：schema 里带协议号，旧卡（envelope@0）在解析阶段就会被挡下。
export const ENVELOPE_SCHEMA = `logideal/envelope@${PROTO_VERSION}`;
