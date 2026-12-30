// Optional multi-executor completion plugins.
//
// Default single-hero deals never touch this registry. A deal opts into
// multi-executor mode by choosing one of the registered plugins at post time
// (or later via setDealExecutorPlugin). Plugins are intentionally small policy
// objects:
//
//   {
//     label,
//     capabilities() -> { multiExecutor: true, mode, ... },
//     onDeliver({ deal, hero }) -> { winner: hero|null, pending?: boolean },
//     onReject({ deal, rejectedHero }) -> nextHero|null,
//     select({ deal, hero, by }) -> hero,
//   }
//
// The registry mirrors rail/transport/authority/keycustody: register/get/list,
// remove/disable, active default, and a file plugin loader.
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const EXECUTORS = new Map();
let activeExecutor = null;

export const EXECUTOR_ALIASES = Object.freeze({
  race: 'race',
  'first-wins': 'race',
  'first-valid-delivery': 'race',
  'client-select': 'client-select',
  'client-choice': 'client-select',
  'client-pick': 'client-select',
  fallback: 'fallback',
  substitute: 'fallback',
});

function canonicalName(name) {
  const raw = String(name ?? '').trim();
  return EXECUTOR_ALIASES[raw] || raw;
}

export function registerExecutorPlugin(name, impl, opts = {}) {
  const n = canonicalName(name);
  if (!n) throw new Error('executor plugin name must be a non-empty string');
  if (!impl || typeof impl !== 'object') throw new Error(`executor plugin ${n} must be an object`);
  if (typeof impl.capabilities !== 'function') throw new Error(`executor plugin ${n} must implement capabilities()`);
  if (typeof impl.onDeliver !== 'function') throw new Error(`executor plugin ${n} must implement onDeliver()`);
  if (EXECUTORS.has(n) && !opts.replace) {
    throw new Error(`executor plugin already registered: ${n} (refusing to replace silently)`);
  }
  const entry = {
    name: n,
    label: impl.label || n,
    builtin: !!opts.builtin,
    enabled: impl.enabled !== false,
    ...impl,
  };
  EXECUTORS.set(n, entry);
  return n;
}

export function getExecutorPlugin(name) {
  const n = canonicalName(name);
  const p = EXECUTORS.get(n);
  if (!p) {
    throw new Error(`executor plugin not found: ${name} (registered: ${[...EXECUTORS.keys()].join(', ') || 'none'})`);
  }
  if (p.enabled === false) throw new Error(`executor plugin is disabled/removed: ${n}`);
  return p;
}

export function hasExecutorPlugin(name) {
  const p = EXECUTORS.get(canonicalName(name));
  return !!p && p.enabled !== false;
}

export function listExecutorPlugins({ includeDisabled = false } = {}) {
  return [...EXECUTORS.values()]
    .filter((p) => includeDisabled || p.enabled !== false)
    .map((p) => ({
      name: p.name,
      label: p.label,
      builtin: !!p.builtin,
      enabled: p.enabled !== false,
      capabilities: p.capabilities(),
    }));
}

// "Removable" means a plugin can be taken out of the selectable set without
// editing core code. Built-ins can be re-installed with installBuiltinExecutorPlugins().
export function removeExecutorPlugin(name) {
  const n = canonicalName(name);
  const p = EXECUTORS.get(n);
  if (!p) return false;
  if (activeExecutor === n) activeExecutor = null;
  return EXECUTORS.delete(n);
}

export function disableExecutorPlugin(name) {
  const p = EXECUTORS.get(canonicalName(name));
  if (!p) throw new Error(`executor plugin not found: ${name}`);
  p.enabled = false;
  if (activeExecutor === p.name) activeExecutor = null;
  return p.name;
}

export function enableExecutorPlugin(name) {
  const p = EXECUTORS.get(canonicalName(name));
  if (!p) throw new Error(`executor plugin not found: ${name}`);
  p.enabled = true;
  return p.name;
}

export function setActiveExecutorPlugin(name) {
  if (name == null || name === '') { activeExecutor = null; return null; }
  const p = getExecutorPlugin(name);
  activeExecutor = p.name;
  return activeExecutor;
}

export function activeExecutorPluginName() {
  return activeExecutor;
}

// ===== Built-in policies =====
export function installBuiltinExecutorPlugins({ replace = true } = {}) {
  const cap = (mode, extra = {}) => ({
    multiExecutor: true,
    mode,
    simultaneousCompletion: true,
    switchable: true,
    removable: true,
    ...extra,
  });

  registerExecutorPlugin('race', {
    label: '同时多受托方 · 先有效交付者胜（race）',
    capabilities: () => cap('race', { winnerRule: 'first-valid-delivery', fallback: false, clientSelection: false }),
    onDeliver({ deal, hero }) {
      const wonBy = deal?.executorWinner ?? (deal?.delivery ? deal.delivery.by : null);
      if (wonBy && wonBy !== hero) return { winner: null, rejected: `deal already delivered by ${wonBy}` };
      return { winner: hero };
    },
    onReject({ deal }) {
      return null;
    },
    select({ hero }) {
      return hero;
    },
  }, { builtin: true, replace });

  registerExecutorPlugin('client-select', {
    label: '同时多受托方 · 委托方选定（client selection）',
    capabilities: () => cap('client-select', { winnerRule: 'client-selection', fallback: false, clientSelection: true }),
    onDeliver() {
      return { winner: null, pending: true };
    },
    onReject({ deal, rejectedHero }) {
      const next = (deal.executorCandidates || []).find((c) =>
        c.hero !== rejectedHero && c.status !== 'rejected' && c.status !== 'withdrawn');
      return next?.hero ?? null;
    },
    select({ hero }) {
      return hero;
    },
  }, { builtin: true, replace });

  registerExecutorPlugin('fallback', {
    label: '同时多受托方 · 首位被拒则候补（fallback/substitute）',
    capabilities: () => cap('fallback', { winnerRule: 'first-valid-delivery-then-substitute', fallback: true, clientSelection: false }),
    onDeliver({ deal, hero }) {
      const wonBy = deal?.executorWinner ?? (deal?.delivery ? deal.delivery.by : null);
      if (wonBy && wonBy !== hero) return { winner: null, rejected: `deal already delivered by ${wonBy}` };
      return { winner: hero };
    },
    onReject({ deal, rejectedHero }) {
      const candidates = (deal.executorCandidates || []).filter((c) =>
        c.hero !== rejectedHero && c.status !== 'rejected' && c.status !== 'withdrawn');
      if (candidates.length) {
        // Prefer a candidate who already delivered, then declaration order.
        const delivered = candidates.find((c) => (deal.executorDeliveries || []).some((x) => x.hero === c.hero));
        return (delivered || candidates[0]).hero;
      }
      return null;
    },
    select({ hero }) {
      return hero;
    },
  }, { builtin: true, replace });

  return listExecutorPlugins().map((p) => p.name);
}

installBuiltinExecutorPlugins({ replace: true });

// ===== Custom plugin loader (same pattern as transports/authority) =====
export async function loadExecutorPlugin(spec, opts = {}) {
  if (!spec) return null;
  const path = resolve(String(spec));
  if (!existsSync(path)) throw new Error(`executor plugin not found: ${path}`);
  const mod = await import(pathToFileURL(path).href);
  const plugin = mod.default ?? mod.executor ?? mod.executorPlugin ?? mod;
  if (typeof plugin === 'function') {
    const out = await plugin({
      registerExecutorPlugin: (name, impl) => registerExecutorPlugin(name, impl, { replace: !!opts.replace }),
      getExecutorPlugin,
      listExecutorPlugins,
    });
    const name = typeof out === 'object' && out ? out.name : out;
    if (typeof name !== 'string' || !name.trim()) {
      throw new Error('executor plugin register() must return the plugin name');
    }
    getExecutorPlugin(name);
    return canonicalName(name);
  }
  if (plugin && typeof plugin === 'object' && plugin.name) {
    return registerExecutorPlugin(plugin.name, plugin, { replace: !!opts.replace });
  }
  throw new Error('executor plugin must export { name, capabilities, onDeliver } or a register() function');
}
