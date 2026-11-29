// LogiDeal v0.1 — public exports（模块化：任何模块可独立 import，供 opencode/Agent 复用）
export { DealStore, STATES, newId, dealSnapshot, postQuest, acceptQuest, relinquishQuest, submitEvidence, settleQuest, refundQuest, buildRecord, finalizeRecord } from './deal.js';
export { escrow, loadOrCreateWalletKey } from './escrow.js';
export {
  DEFAULT_CRYPTO, registerCrypto, getCrypto, listCryptos, setActiveCrypto, activeCryptoName,
} from './crypto.js';
export {
  createWallet, deleteWallet, renameWallet, listWallets, getWallet, defaultWallet,
  ensureDefaultWallet, sign, verify, verifyWithKey, walletIdShort, openWalletHost, legacyStructureNotice,
} from './wallet.js';
export {
  registerAdjudicator, getAdjudicator, MockAdjudicator,
  OpenAICompatibleAdjudicator, registerAdjudicatorFromEnv, exportDealFile,
  callOpenAICompatible, readLocalConfig, effectiveAiSettings, ensureAiAdjudicator,
  AML_SYSTEM_PROMPT, AML_SYSTEM_PROMPT_VERSION, AML_SYSTEM_PROMPT_SHA256,
} from './adjudicator.js';
export { startApi } from './api.js';
export { startMcp, PROTOCOL_VERSION } from './mcp.js';
export { ConnectorRegistry, QUARANTINE } from './connector.js';
