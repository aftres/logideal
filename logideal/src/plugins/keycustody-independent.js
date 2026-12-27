// LogiDeal 规格2 — 独立钥匙托管插件（零 npm 依赖）
//
// ⚠️ 信任边界声明：
//   dir 模式是用「委托人钱包目录之外的独立目录」来模拟独立信任域，便于测试与复现；
//   生产环境必须由仲裁者（AI 服务或人类仲裁者）在真正异机 / 异进程 / 异主体的机器上持有
//   LOGIDEAL_KEY_CUSTODIAN_DIR（或 endpoint），绝不能跑在委托人机器上——
//   跑在委托人机器上的托管方不算独立，委托人可以删钱包、关机或拒不放款。
//
// 挂单：K 用托管域自己的 X25519 公钥封存进托管域，委托人 wallet.key 不参与解封；
//       封存后默认抹掉委托人 keys/ 里的本机 K 包封，使仲裁者成为 K 的唯一持有人。
// 放行：仅当 verdict.outcome === 'release'，托管方独立解封 K 并为受托方一次性公钥装胶囊；
//       人工裁决（manual/<party>）必须经第二人再确认（另一方或显式配置的独立仲裁者）。
import { resolve, relative, isAbsolute, sep } from 'node:path';
import {
  exportRawKey, sealKeyToPublic, sealKeyToDomain, openKeyFromDomain, dropLocalKey,
} from '../escrow.js';
import { registerKeyCustodian } from '../keycustody.js';
import { capsuleCommit, fileKeyAad, keyCommit } from '../filekey.js';

export const INDEPENDENT_CUSTODIAN_NAME = 'independent';

const isInside = (child, parent) => {
  const rel = relative(parent, child);
  return rel === '' || (!rel.startsWith(`..${sep}`) && rel !== '..' && !isAbsolute(rel));
};

function assertSeparateDomain(dir, root) {
  if (root) {
    const d = resolve(dir);
    const r = resolve(root);
    if (d === r || isInside(d, r) || isInside(r, d)) {
      throw new Error('独立钥匙托管域不得与委托人钱包目录重合或位于其内（生产必须真正异机/异主体）');
    }
  }
}

function configOf(opts = {}) {
  const dir = opts.dir ?? process.env.LOGIDEAL_KEY_CUSTODIAN_DIR ?? null;
  const endpoint = opts.endpoint ?? process.env.LOGIDEAL_KEY_CUSTODIAN_URL ?? null;
  return {
    dir: dir ? resolve(String(dir)) : null,
    endpoint: endpoint ? String(endpoint).replace(/\/+$/, '') : null,
    arbitratorId: opts.arbitratorId ? String(opts.arbitratorId).trim() : null,
    keepLocalKey: opts.keepLocalKey === true,
  };
}

async function postJson(url, body) {
  if (typeof fetch !== 'function') throw new Error('远端托管端点需要 Node >= 18 的 fetch');
  let res;
  try {
    res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
  } catch (e) {
    throw new Error(`key custodian endpoint unreachable: ${e.message}`);
  }
  if (!res.ok) throw new Error(`key custodian endpoint rejected the request (HTTP ${res.status})`);
  let json;
  try { json = await res.json(); } catch { throw new Error('key custodian endpoint returned invalid JSON'); }
  if (!json || typeof json !== 'object' || json.error) {
    throw new Error(`key custodian endpoint error: ${json?.error || 'invalid response'}`);
  }
  return json;
}

// 人工裁决（manual/<party>）的第二人确认闸门：单人不得自放。
function assertManualSecondConfirmation({ verdict, deal, confirmBy, secondConfirmation, arbitratorId }) {
  const adj = String(verdict?.adjudicator ?? '').trim();
  if (!adj) throw new Error('key custody release requires a verdict that names its adjudicator');
  const m = /^manual(?::(.+))?$/.exec(adj);
  if (!m) return; // AI / mock / 自定义注册仲裁器：由仲裁器身份本身负责独立性
  const judge = String(m[1] ?? '').trim();
  const who = String(confirmBy ?? '').trim();
  if (!judge) throw new Error('manual verdict must name the adjudicating party');
  if (!who) throw new Error('manual release needs a second confirmer (confirmBy), single-party release refused');
  if (who === judge) throw new Error('manual release cannot be self-confirmed by the adjudicator');
  const other = judge === deal?.client ? deal?.hero : (judge === deal?.hero ? deal?.client : null);
  if (!other) throw new Error('manual adjudicator is not a party of this deal');
  if (who === other) return; // 另一方二次确认
  if (secondConfirmation === true && arbitratorId && who === arbitratorId
      && who !== deal?.client && who !== deal?.hero) return; // 显式独立仲裁者二次确认
  throw new Error('manual release needs confirmation by the other party or an explicitly configured independent arbitrator');
}

/** 创建独立托管实现（可传 dir / endpoint / arbitratorId / keepLocalKey）。 */
export function createIndependentKeyCustodian(opts = {}) {
  const cfg = configOf(opts);
  const requireConfig = () => {
    if (!cfg.dir && !cfg.endpoint) {
      throw new Error('独立钥匙托管未配置：请设置 LOGIDEAL_KEY_CUSTODIAN_DIR（或传 dir / endpoint）');
    }
  };

  return {
    describe() {
      return {
        mode: 'independent',
        label: '独立仲裁钥匙托管',
        independent: true,
        configured: !!(cfg.dir || cfg.endpoint),
        backend: cfg.endpoint ? 'remote-endpoint' : (cfg.dir ? 'independent-dir' : 'unconfigured'),
        dir: cfg.dir,
        endpoint: cfg.endpoint,
        extraSteps: 0,
        manualRequiresSecondConfirmation: true,
        contractVersion: 1,
        limitations: 'dir 模式仅模拟独立信任域；生产必须真正异机/异主体，并把托管方运行在委托人控制之外。',
      };
    },

    async seal({ deal, key, root }) {
      requireConfig();
      if (!deal?.id || !deal?.asset?.keyCommit) throw new Error('seal requires a deal with id and asset.keyCommit');
      const raw = Buffer.isBuffer(key) || typeof key === 'string'
        ? Buffer.from(key)
        : exportRawKey(root, deal.asset);
      if (raw.length !== 32 || keyCommit(raw) !== deal.asset.keyCommit) {
        throw new Error('independent key custody: key does not match the signed key commitment');
      }
      if (cfg.dir) {
        assertSeparateDomain(cfg.dir, root);
        const sealed = sealKeyToDomain(cfg.dir, deal, raw, { independent: true });
        // 抹掉委托人本机的 K 包封：仲裁者成为 K 的唯一持有人，委托人删钱包/关机也不影响放行。
        const dropped = cfg.keepLocalKey ? null : dropLocalKey(root, deal.asset);
        return { ...sealed, mode: 'independent', independent: true, droppedLocalKey: !!dropped?.dropped };
      }
      const res = await postJson(`${cfg.endpoint}/seal`, {
        deal: { id: deal.id, client: deal.client, hero: deal.hero ?? null, asset: deal.asset },
        key: raw.toString('base64'),
      });
      if (!res.custodyRef || res.keyCommit !== deal.asset.keyCommit) {
        throw new Error('independent key custody endpoint returned an invalid seal result');
      }
      const dropped = cfg.keepLocalKey ? null : dropLocalKey(root, deal.asset);
      return { ...res, mode: 'independent', independent: true, droppedLocalKey: !!dropped?.dropped };
    },

    async release({ deal, verdict, root, recipientPub, recordHash, payee, confirmBy, secondConfirmation }) {
      requireConfig();
      if (verdict?.outcome !== 'release') throw new Error('independent key custody refuses to release: verdict is not release');
      assertManualSecondConfirmation({ verdict, deal, confirmBy, secondConfirmation, arbitratorId: cfg.arbitratorId });
      if (!recipientPub || !deal?.id || !recordHash || !payee) {
        throw new Error('independent key custody release requires deal, recipientPub, recordHash and payee');
      }
      let raw;
      let ciphertextSha256 = deal.asset?.ciphertextSha256 ?? null;
      if (cfg.dir) {
        assertSeparateDomain(cfg.dir, root);
        const expected = {
          keyCommit: deal.asset?.keyCommit ?? null,
          ciphertextSha256: deal.asset?.ciphertextSha256 ?? null,
          sha256: deal.asset?.sha256 ?? null,
          client: deal.client ?? null,
        };
        const opened = openKeyFromDomain(cfg.dir, deal.id, expected);
        if (opened.meta.hero != null && deal.hero != null && opened.meta.hero !== deal.hero) {
          throw new Error('sealed key record hero does not match the deal');
        }
        raw = opened.key;
        ciphertextSha256 = opened.meta.ciphertextSha256 ?? ciphertextSha256;
      } else {
        const res = await postJson(`${cfg.endpoint}/release`, {
          dealId: deal.id, verdict, recipientPub, recordHash, payee, confirmBy, secondConfirmation: !!secondConfirmation,
        });
        if (res.keyCommit !== deal.asset?.keyCommit || !res.capsule || res.capsuleCommit !== capsuleCommit(res.capsule)) {
          throw new Error('independent key custody endpoint returned an invalid capsule');
        }
        return {
          capsule: res.capsule,
          capsuleCommit: res.capsuleCommit,
          keyCommit: res.keyCommit,
          ciphertextSha256: res.ciphertextSha256 ?? ciphertextSha256,
          recordHash,
          payee,
        };
      }
      if (deal.asset?.keyCommit && keyCommit(raw) !== deal.asset.keyCommit) {
        throw new Error('independent key custody: unsealed K does not match the signed key commitment');
      }
      const capsule = sealKeyToPublic(raw, recipientPub, fileKeyAad(deal.id, recordHash, payee));
      return {
        capsule,
        capsuleCommit: capsuleCommit(capsule),
        keyCommit: keyCommit(raw),
        ciphertextSha256,
        recordHash,
        payee,
      };
    },
  };
}

/** 注册独立托管实现；默认可重配（replace: true），便于切换托管域。 */
export function registerIndependentKeyCustodian(name = INDEPENDENT_CUSTODIAN_NAME, opts = {}) {
  return registerKeyCustodian(name, createIndependentKeyCustodian(opts), { replace: true });
}

// 模块被导入时注册（但不激活）：裸奔默认仍是 local，绝不悄悄启用插件。
if (process.env.LOGIDEAL_KEY_CUSTODIAN_DIR || process.env.LOGIDEAL_KEY_CUSTODIAN_URL) {
  registerIndependentKeyCustodian(INDEPENDENT_CUSTODIAN_NAME);
}
