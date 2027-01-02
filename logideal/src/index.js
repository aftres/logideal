// LogiDeal v0.1 — public exports（模块化：任何模块可独立 import，供 opencode/Agent 复用）
export { DealStore, STATES, newId, dealSnapshot, postQuest, acceptQuest, relinquishQuest, revokeAgentAuthority, activeAuthorityRevocations, authorityRevocationAllowed, checkAuthorityRevocationPolicy, checkAuthorityRevocationEntry, authorityRevocationGateScope, authorityRevocationPayload, verifyAuthorityRevocationSignature, REVOCATION_CLOCK_SKEW_MS, authorityEvaluationAnchorMs, isPostDeliveryRevocation, syncMirrors, submitEvidence, settleQuest, refundQuest, fundQuest, verifyRailExecution, buildRecord, finalizeRecord, deliverQuest, selectExecutorQuest, rejectExecutorQuest, objectQuest, autoConfirmQuest, deadlineStatus, normalizeDeadlines, DEADLINE_LIMITS, reissueFailedQuest, failurePrompt, applyDealExecutorPlugin, applyDealDeliverablePlugin } from './deal.js';
export {
  LOCAL_CRACKING_RISK, localCrackingRisk,
  FUTURE_TOPOLOGY_BOUNDARIES, futureTopologyBoundaries,
} from './risk.js';
export {
  EXECUTOR_ALIASES, registerExecutorPlugin, getExecutorPlugin, hasExecutorPlugin,
  listExecutorPlugins, removeExecutorPlugin, disableExecutorPlugin, enableExecutorPlugin,
  setActiveExecutorPlugin, activeExecutorPluginName, installBuiltinExecutorPlugins, loadExecutorPlugin,
} from './executors.js';
export {
  DELIVERABLE_ALIASES, registerDeliverablePlugin, getDeliverablePlugin, hasDeliverablePlugin,
  listDeliverablePlugins, removeDeliverablePlugin, disableDeliverablePlugin, enableDeliverablePlugin,
  setActiveDeliverablePlugin, activeDeliverablePluginName, splitKeyShares, combineKeyShares,
  installBuiltinDeliverablePlugins, prepareDeliverable, loadDeliverablePlugin,
} from './deliverables.js';
export {
  escrow, loadOrCreateWalletKey,
  exportRawKey, importSealedKey, sealKeyToPublic, openKeyFromPrivate,
  ensureDomainKeyPair, sealKeyToDomain, openKeyFromDomain, dropLocalKey,
} from './escrow.js';
export {
  KEY_CUSTODY_CONTRACT_VERSION, DEFAULT_KEY_CUSTODIAN,
  registerKeyCustodian, getKeyCustodian, listKeyCustodians,
  setActiveKeyCustodian, activeKeyCustodianName, sealKey, releaseKey,
} from './keycustody.js';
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
  adjudicatorIdentityOf,
} from './adjudicator.js';
export {
  VERDICT_INPUT_COMMIT_SCHEMA, VERDICT_RECEIPT_SCHEMA, NEGATIVE_RECORD_SCHEMA,
  EXECUTION_ANCHOR_SCHEMA, EXECUTION_ANCHOR_TYPES,
  VERDICT_AUDIT_SEMANTICS, DEFAULT_NEGATIVE_ITEMS,
  dealVerdictInput, normalizeAdjudicatorIdentity, commitVerdictInput,
  buildVerdictReceipt, verifyVerdictChain,
  normalizeExecutionAnchor, inferExecutionAnchor,
} from './verdict-audit.js';
export {
  REVOCATION_POSITION_RULE_ID, AUTHORITATIVE_REVOCATION_RULE, REVOCATION_OUTCOME_MATRIX,
  strictIsoMs as strictRevocationIsoMs, authorityAnchor, revocationChainPosition,
  evaluateRevocationTiming, isPostDeliveryRevocationByRule, revocationChainSnapshot,
  validateRevocationSnapshot, validateRevocationSnapshotAgainstDeal,
} from './revocation-rule.js';
export {
  registerAuthorityProvider, getAuthorityProvider, listAuthorityProviders,
  setActiveAuthorityProvider, activeAuthorityProviderName, checkAuthority,
  isAuthorityBlocked, describeAuthorityResult, loadAuthorityPlugin, AUTHORITY_STATUSES,
} from './authority.js';
export { startApi } from './api.js';
export {
  registerRail, getRail, listRails, railLock, railRelease, railRefund,
  railAfterAcceptSync, railOnDealCardSync, railOnAcceptCardSync, railFund,
  railImportPresignSync, railSignRefundSync, railOnVerdictSync, railVerifyExecution,
} from './rail.js';
export {
  registerObserver, getObserver, listObservers, observeAddress, observeTx, observeUtxos, verifyPayment, verifyAddressProof, buildAddressChallenge,
} from './observer.js';
export {
  normalizeValue, releaseAmount, describeValue, sameValue, isDivisible,
} from './value.js';
export {
  identifyBuffer, identifyFile, normalizeClaim, inspectPreview,
} from './identify.js';
export { canonicalize } from './canonical.js';
export {
  RECEIPT_VERSION, RECEIPT_PHASES, stampReceipt, bindReceiptToBody, checkReceipt, describeReceipt,
} from './receipt.js';
export {
  DEAL_RECEIPT_SCHEMA, makeDealReceipt, verifyDealReceipt,
} from './deal-receipt.js';
export {
  DEAL_PROOF_SCHEMA, makeDealProof, verifyDealProof, exportDealProof,
  attachVerdictAudit, verifyVerdictAudit,
} from './deal-proof.js';
export {
  makePairCard, addPeerFromCard, listPeers, readPeers,
  makeDealCard, importDealCard, makeAcceptCard, importAcceptCard,
  makeEvidenceCard, importEvidenceCard, makeDeliverCard, importDeliverCard,
  makeObjectionCard, importObjectionCard, makeVerdictCard, importVerdictCard,
  makeConfirmCard, importConfirmCard, makeCoinPresignCard, importCoinPresignCard, composeRecord, bodyHash,
  makeFileCard, importFileCard, makeRevocationCard, importRevocationCard, importCard,
  releaseVerdictFileKey, makeCustodialVerdictCard, importExternalFileKey,
  CARD_TYPES, ENVELOPE_VERSION, signCanonical, verifyCanonical, publicKeyB64, walletIdOfPublicKeyB64,
} from './peer.js';
export {
  sha256Hex, ed25519PublicToX25519, ed25519PrivateToX25519,
  generateX25519Pair, generateFileKey, keyCommit,
  encryptCardPayload, decryptCardPayload, createCapsule, openCapsule,
  capsuleCommit, fileKeyAad, CARD_ENCRYPTION_ALG, FILE_KEY_CAPSULE_ALG,
} from './filekey.js';
export { createDealFileKey, readDealFileKey, hasDealFileKey } from './deal-filekey.js';
export {
  TOFU_SCHEMA, DEFAULT_MAX_ATTEMPTS, tofuSeal, tofuRelease, tofuRefund, tofuCheckJudge, tofuInsert, tofuGuard,
  tofuShatter, tofuOpenRecipient, tofuState, flushTofuAnchorQueue, findTofuRecord, tofuRefOwner,
  tofuRefBelongsToOther, tofuUnwrapEnvelopeForDelivery, tofuVerifyReadOnly,
} from './tofu.js';
export {
  createAnchor, loadAnchor, anchorSeal, anchorInsert, anchorDestroy, anchorState, anchorPublicInfo,
  writeAnchorPin, readAnchorPin, verifyReleaseReceipt,
} from './tofu3-anchor.js';
export { createJudge, loadJudge, judgeSignVerdict, verifyVerdictToken, judgeFromEnv } from './tofu3-judge.js';
export {
  MAX_BOX_BYTES, createTransportIdentity, transportPublicFromB64, mailboxIdOf,
  issueToken, verifyToken, sealBox, openBox,
} from './transport.js';
export {
  registerTransport, getTransport, listTransports, transportFor,
  sendBox, receiveBoxes, ackBoxes, watchBoxes, relayChannel, folderChannel,
  effectiveTransportSettings, probeRelay, loadTransportPlugin, loadConfiguredTransportPlugin,
} from './transports.js';
export {
  ensureCourier, loadCourier, setCourierRelays, setCourierInbox, courierInvite, inviteLine,
  courierStatus, pushCardToPeer, pullCards, pullAllInboxes, watchInboxes,
} from './courier.js';
export {
  encodePairToken, decodePairInput, isPairToken, PAIR_TOKEN_PREFIX,
  encodeTaskToken, decodeTaskInput, isTaskToken, TASK_TOKEN_PREFIX,
} from './paircode.js';
export { armDeal, disarmDeal, readArmed, armedSummary, dispatchArmedDeals, dispatchArmedForPeer } from './tasks.js';
export { startMcp, PROTOCOL_VERSION } from './mcp.js';
export { ConnectorRegistry, QUARANTINE } from './connector.js';
