// Honest risk declaration + future topology boundaries.
//
// The local-first file rail encrypts a file with a per-deal random 32-byte key K.
// That solves key reuse across deals, but it does NOT turn a low-entropy plaintext
// into a high-entropy secret: anyone who obtains the ciphertext can try guesses
// locally and compare sha256(guess) with the public plaintext hash. We therefore
// state the limits up front instead of promising "unbreakable" custody.

export const LOCAL_CRACKING_RISK = Object.freeze({
  schema: 'logideal-local-cracking-risk@1',
  keyModel: 'per-deal random 32-byte file key (K), wrapped locally and delivered by capsule',
  perDealRandomKeyBytes: 32,
  noBruteForcePromise: true,
  lowEntropyPlaintextEnumeration: {
    applies: true,
    note: 'The public plaintext sha256 lets an attacker with the ciphertext (or local wallet files) enumerate low-entropy guesses offline. Use a high-entropy secret or add your own pre-encryption if the content is guessable.',
  },
  previewByteLeakage: {
    applies: true,
    note: 'Derived preview/thumbnail bytes are embedded in deal cards as public metadata and can reveal information about the original file.',
  },
  localWalletReaderRisk: {
    applies: true,
    note: 'Anyone who can read this machine\'s wallet files (wallet.key, id.key, keys/, escrow/) can decrypt or claim local escrowed content. Local file access is the trust boundary.',
  },
  extraRounds: 0,
  extraKdfRounds: 0,
  note: 'No additional key-stretching/extra encryption rounds are added on top of the file rail; honest local-cracking risk is disclosed, not hidden.',
});

export function localCrackingRisk() {
  return JSON.parse(JSON.stringify(LOCAL_CRACKING_RISK));
}

// Product boundary only: do NOT build multi-party topology here.
// One-to-many / many-to-one / many-to-many settlement topology stays a future
// boundary even though executor plugins and split-deliverable plugins exist.
export const FUTURE_TOPOLOGY_BOUNDARIES = Object.freeze([
  Object.freeze({
    id: 'one-to-many',
    status: 'future-boundary',
    note: 'One client to many independent counterparties is not a first-class settlement topology yet.',
  }),
  Object.freeze({
    id: 'many-to-one',
    status: 'future-boundary',
    note: 'Many clients funding one settlement is not implemented as a M:N contract topology.',
  }),
  Object.freeze({
    id: 'many-to-many',
    status: 'future-boundary',
    note: 'General many-to-many contracts/multi-sig coalitions remain outside the current single-contract model.',
  }),
]);

export function futureTopologyBoundaries() {
  return FUTURE_TOPOLOGY_BOUNDARIES.map((x) => ({ ...x }));
}
