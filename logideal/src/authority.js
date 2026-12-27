// Optional external authority providers (Agent Passport / CAAR compatible boundary).
//
// This module is deliberately small and dependency-free. LogiDeal's core only knows
// a normalized result; it never imports a specific authority system.
//
// Provider contract (synchronous):
//   registerAuthorityProvider(name, {
//     label?,
//     verify({ deal, side, principal, agent, action, now, reference? }) -> {
//       status: 'valid' | 'revoked' | 'invalid' | 'indeterminate'
//             | 'unsupported' | 'unavailable' | 'not_applicable',
//       reason?, code?, reference?, revokedAt?
//     }
//   })
//
// Meaning of statuses:
//   valid           - provider verified active authority at `now`
//   not_applicable  - no external authority claim applies to this context
//   revoked/invalid - authority denied
//   indeterminate/unsupported/unavailable - validity could not be established
//
// Optional `revokedAt` (strict ISO date/time, also accepted as `at`/`effectiveAt`)
// lets the core distinguish a revocation before delivery/verdict from a
// post-delivery revocation; without a timestamp, a blocked result stays
// fail-closed for released work. Context also carries `deliveredAt`.
//
// The core fails closed for every status other than valid/not_applicable on gated
// actions and automated release, never blocks refund/timeout safety, and keeps
// legacy behavior byte-for-byte unchanged when no provider is active.
// Providers must be synchronous: the state machine has synchronous performance
// gates. A Promise, throw, or malformed result is normalized to a fail-closed
// status instead of being treated as valid.
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const AUTHORITY_STATUSES = Object.freeze([
  'valid', 'revoked', 'invalid', 'indeterminate', 'unsupported', 'unavailable', 'not_applicable',
]);

const PROVIDERS = new Map();
let activeProviderName = null;
const ISO_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;

function oneLine(v, max = 400) {
  return String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
}

function referenceOf(v) {
  return v == null ? null : String(v).slice(0, 500);
}

export function registerAuthorityProvider(name, impl) {
  const id = typeof name === 'string' ? name.trim() : '';
  if (!id) throw new Error('authority provider name must be a non-empty string');
  if (!impl || typeof impl !== 'object' || typeof impl.verify !== 'function') {
    throw new Error(`authority provider ${id} must implement verify(ctx)`);
  }
  if (PROVIDERS.has(id)) {
    throw new Error(`authority provider already registered: ${id} (refusing to replace silently)`);
  }
  PROVIDERS.set(id, { ...impl, name: id, label: impl.label || id });
  return id;
}

export function getAuthorityProvider(name) {
  const id = typeof name === 'string' ? name.trim() : '';
  const provider = PROVIDERS.get(id);
  if (!provider) {
    throw new Error(`authority provider not found: ${id || '(empty)'} (registered: ${[...PROVIDERS.keys()].join(', ') || 'none'})`);
  }
  return provider;
}

export function listAuthorityProviders() {
  return [...PROVIDERS.values()].map((p) => ({ name: p.name, label: p.label }));
}

// Selecting an active provider is explicit opt-in; no provider means legacy behavior.
export function setActiveAuthorityProvider(name = null) {
  if (name == null || String(name).trim() === '') {
    activeProviderName = null;
    return null;
  }
  const id = String(name).trim();
  getAuthorityProvider(id); // unknown names fail loudly, never silently degrade
  activeProviderName = id;
  return id;
}

export function activeAuthorityProviderName() {
  return activeProviderName;
}

function normalizeResult(raw, provider, ctx) {
  const reference = referenceOf(raw && typeof raw === 'object' ? raw.reference : null)
    ?? referenceOf(ctx?.reference);
  const base = { provider, verified: false, ...(reference ? { reference } : {}) };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      ...base,
      status: 'indeterminate',
      code: 'INVALID_PROVIDER_RESULT',
      reason: 'authority provider returned a non-object result',
    };
  }
  const status = typeof raw.status === 'string' ? raw.status.trim() : '';
  if (!AUTHORITY_STATUSES.includes(status)) {
    return {
      ...base,
      status: 'indeterminate',
      code: 'INVALID_PROVIDER_STATUS',
      reason: `authority provider returned an unknown status: ${oneLine(status, 80) || '(empty)'}`,
    };
  }
  const out = { ...base, status, verified: status === 'valid' };
  if (raw.code != null && String(raw.code).trim()) out.code = oneLine(raw.code, 100);
  if (raw.reason != null && String(raw.reason).trim()) out.reason = oneLine(raw.reason);
  const revokedAt = raw.revokedAt ?? raw.at ?? raw.effectiveAt;
  if (typeof revokedAt === 'string' && ISO_TIME_RE.test(revokedAt) && Number.isFinite(Date.parse(revokedAt))) {
    out.revokedAt = new Date(Date.parse(revokedAt)).toISOString();
  }
  return out;
}

// Run the active (or explicitly named) provider. This function never throws:
// unavailable/broken providers normalize to fail-closed results.
export function checkAuthority(ctx = {}) {
  const providerName = ctx.provider === undefined ? activeProviderName : ctx.provider;
  const reference = referenceOf(ctx.reference);
  if (!providerName) {
    return {
      status: 'not_applicable',
      provider: null,
      verified: false,
      code: 'NO_PROVIDER',
      reason: 'no external authority provider configured',
      ...(reference ? { reference } : {}),
    };
  }
  const id = String(providerName).trim();
  let provider;
  try {
    provider = getAuthorityProvider(id);
  } catch (e) {
    return {
      status: 'unavailable',
      provider: id || null,
      verified: false,
      code: 'PROVIDER_NOT_REGISTERED',
      reason: oneLine(e.message),
      ...(reference ? { reference } : {}),
    };
  }
  const now = ctx.now ?? new Date().toISOString();
  const callCtx = { ...ctx, provider: id, now };
  let raw;
  try {
    raw = provider.verify(callCtx);
  } catch (e) {
    return {
      status: 'unavailable',
      provider: id,
      verified: false,
      code: 'PROVIDER_ERROR',
      reason: oneLine(e?.message || e),
      ...(reference ? { reference } : {}),
    };
  }
  if (raw && typeof raw.then === 'function') {
    // Keep the synchronous state machine synchronous; do not leave an unhandled rejection.
    try { raw.catch(() => {}); } catch { /* ignore */ }
    return {
      status: 'indeterminate',
      provider: id,
      verified: false,
      code: 'ASYNC_PROVIDER_UNSUPPORTED',
      reason: 'authority provider returned a Promise; verification must be synchronous',
      ...(reference ? { reference } : {}),
    };
  }
  return normalizeResult(raw, id, callCtx);
}

// Only valid / not_applicable allow gated actions and automated release.
export function isAuthorityBlocked(result) {
  return !!result && result.status !== 'valid' && result.status !== 'not_applicable';
}

export function describeAuthorityResult(result) {
  if (!result) return 'authority check missing';
  const head = [result.provider || 'authority', result.status || 'unknown'].join(': ');
  const code = result.code ? ` (${result.code})` : '';
  const reason = result.reason ? ` - ${result.reason}` : '';
  const ref = result.reference ? ` [ref: ${result.reference}]` : '';
  return `${head}${code}${reason}${ref}`;
}

// Optional one-file plugin loader (same shape as transport plugins). The plugin
// may export { name, verify } or a register(context) function returning the name.
export async function loadAuthorityPlugin(spec) {
  if (!spec) return null;
  const path = resolve(String(spec));
  if (!existsSync(path)) throw new Error(`authority plugin not found: ${path}`);
  const mod = await import(pathToFileURL(path).href);
  const plugin = mod.default ?? mod.authority ?? mod;
  if (typeof plugin === 'function') {
    const out = await plugin({ registerAuthorityProvider, getAuthorityProvider, listAuthorityProviders, setActiveAuthorityProvider });
    const name = typeof out === 'object' && out ? out.name : out;
    if (typeof name !== 'string' || !name.trim()) {
      throw new Error('authority plugin register() must return the provider name');
    }
    getAuthorityProvider(name);
    return name;
  }
  if (plugin && typeof plugin === 'object' && plugin.name) return registerAuthorityProvider(plugin.name, plugin);
  throw new Error('authority plugin must export { name, verify } or a register() function that returns the provider name');
}
