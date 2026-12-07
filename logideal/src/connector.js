// LogiDeal v0.1 — connector registry（第三方对接注册表 + 三道闸黑名单，NFT-SPEC.md §5）
// 1. allowlist 模式  2. 手动 denylist  3. 行为统计自动隔离（AML 标记率）
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

export const QUARANTINE = { MIN_DEALS: 5, FLAG_RATE_THRESHOLD: 0.5 }; // 经手≥5笔且标记率≥50% → 自动隔离

export class ConnectorRegistry {
  constructor(root = join(process.cwd(), 'data')) {
    this.root = root;
    this.file = join(root, 'connectors.json');
    mkdirSync(root, { recursive: true });
    this.state = existsSync(this.file)
      ? JSON.parse(readFileSync(this.file, 'utf8'))
      : { connectors: {}, allowlistMode: false, denylist: {}, quarantined: {} };
  }
  persist() {
    writeFileSync(this.file, JSON.stringify(this.state, null, 2));
  }

  register({ id, name, meta = {} }) {
    if (this.state.denylist[id]) throw new Error(`connector ${id} is denylisted`);
    this.state.connectors[id] = { id, name, meta, registeredAt: new Date().toISOString() };
    this.persist();
    return this.state.connectors[id];
  }

  deny(id, reason = '') {
    // QA-P3-4：未注册 id 不许幽灵拉黑
    if (!this.state.connectors[id]) throw new Error(`connector ${id} not registered (nothing to deny)`);
    this.state.denylist[id] = { reason, at: new Date().toISOString() };
    delete this.state.connectors[id];
    this.persist();
  }

  setAllowlistMode(on) {
    this.state.allowlistMode = !!on;
    this.persist();
  }

  // 运行时闸门：deals 创建/结算前调用，三道闸任一不过即抛错
  assertAllowed(id) {
    if (!id) return; // 无 connector = 内置直连，不受限
    if (this.state.denylist[id]) throw new Error(`connector ${id} DENIED: ${this.state.denylist[id].reason}`);
    if (this.state.quarantined[id]) throw new Error(`connector ${id} QUARANTINED (auto): review required`);
    if (this.state.allowlistMode && !this.state.connectors[id]) {
      throw new Error(`connector ${id} not registered (allowlist mode)`);
    }
  }

  // 行为统计：从本地 store 统计各 connector 经手交易的 AML 标记率
  computeStats(store) {
    const stats = {};
    for (const d of store.list()) {
      const cid = d.connector;
      if (!cid) continue;
      stats[cid] ??= { deals: 0, flagged: 0 };
      stats[cid].deals += 1;
      if ((d.record?.amlFlags ?? []).length > 0) stats[cid].flagged += 1;
    }
    return stats;
  }

  // 自动隔离扫描：返回本次新隔离的 connector 列表
  autoQuarantine(store) {
    const newlyQuarantined = [];
    for (const [cid, s] of Object.entries(this.computeStats(store))) {
      if (this.state.quarantined[cid] || this.state.denylist[cid]) continue;
      if (s.deals >= QUARANTINE.MIN_DEALS && s.flagged / s.deals >= QUARANTINE.FLAG_RATE_THRESHOLD) {
        this.state.quarantined[cid] = {
          reason: `auto: aml flag rate ${(s.flagged / s.deals).toFixed(2)} over ${s.deals} deals`,
          at: new Date().toISOString(),
        };
        newlyQuarantined.push(cid);
      }
    }
    if (newlyQuarantined.length) this.persist();
    return newlyQuarantined;
  }

  reinstate(id) {
    delete this.state.quarantined[id]; // 人工复核后恢复
    this.persist();
  }
}
