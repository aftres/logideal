// LogiDeal 版本号唯一来源：package.json（/health、/api、openapi、MCP serverInfo 都读这里）
import { readFileSync } from 'node:fs';

export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
