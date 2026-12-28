// 2026-12-28 next-result spec: one authoritative rule for revocation effective time
// versus chain position. Pure, zero-dependency, shared by live settlement, receipt/proof
// offline verification and verdict-chain offline recomputation.
//
// Rule REP-1:
//   - The ordered deal log is the chain. A revocation's effective position is its
//     log entry relative to the earliest adjudication anchor event (delivered,
//     objection, settled, verdict refund).
//   - Claimed `at` is metadata only. If the claimed timestamp classifies the
//     revocation differently from its chain position (backdated or forward-dated),
//     the entry is rejected/marked and never silently flips an adjudicated outcome.
//   - Deals without a log position (legacy/manual fixtures) fall back to the
//     earliest delivery/verdict/objection/release/refund timestamp.

export const REVOCATION_POSITION_RULE_ID = 'REP-1';
export const AUTHORITATIVE_REVOCATION_RULE = `${REVOCATION_POSITION_RULE_ID}: chain position in the deal log controls, not the self-claimed at; a claimed at that conflicts with the chain position (backdated or forward-dated) is rejected and never changes an adjudicated outcome.`;

const ANCHOR_EVENTS = new Set(['delivered', 'objection', 'settled', 'verdict refund']);
const REVOCATION_EVENTS = new Set(['authority revoked', 'authority revoked (peer)']);

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

// Strict ISO 8601 time (reject invalid dates that Date.parse would normalize).
const ISO_TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(Z|[+-]\d{2}:\d{2})$/;
export function strictIsoMs(v) {
  if (typeof v !== 'string') return NaN;
  const m = ISO_TIME_RE.exec(v);
  if (!m) return NaN;
  const [, y, mo, da, h, mi, s, frac, tz] = m;
  const ms = frac ? Number(frac.padEnd(3, '0')) : 0;
  const t = Date.parse(v);
  if (!Number.isFinite(t)) return NaN;
  const check = new Date(Date.UTC(+y, +mo - 1, +da, +h, +mi, +s, ms));
  if (check.getUTCFullYear() !== +y || check.getUTCMonth() + 1 !== +mo || check.getUTCDate() !== +da
    || check.getUTCHours() !== +h || check.getUTCMinutes() !== +mi || check.getUTCSeconds() !== +s) return NaN;
  if (tz !== 'Z') {
    const off = /^([+-])(\d{2}):(\d{2})$/.exec(tz);
    if (!off || +off[2] > 23 || +off[3] > 59) return NaN;
  }
  return t;
}

// Earliest adjudication anchor from the ordered deal log; timestamp fallback for
// legacy/manual fixtures that do not carry a log entry for delivery/verdict.
export function authorityAnchor(d) {
  const log = Array.isArray(d?.log) ? d.log : [];
  for (let i = 0; i < log.length; i++) {
    const e = log[i];
    if (e && ANCHOR_EVENTS.has(e.event)) {
      return {
        index: i,
        event: e.event,
        at: typeof e.at === 'string' ? e.at : null,
        atMs: strictIsoMs(e.at),
        source: 'log-order',
      };
    }
  }
  const times = [
    d?.delivery?.at,
    d?.verdict?.at,
    d?.review?.objection?.at,
    d?.release?.at,
    d?.refund?.at,
  ].map(strictIsoMs).filter(Number.isFinite);
  if (times.length) {
    const min = Math.min(...times);
    return { index: null, event: null, at: new Date(min).toISOString(), atMs: min, source: 'timestamp-fallback' };
  }
  return { index: null, event: null, at: null, atMs: NaN, source: 'none' };
}

// Position of a revocation entry in the ordered deal log (first matching
// event for the same agent + principal; permission matrix keeps it unique).
export function revocationChainPosition(d, rev) {
  const log = Array.isArray(d?.log) ? d.log : [];
  const agent = String(rev?.agent ?? '').trim();
  const principal = rev?.principal ?? 'hero';
  for (let i = 0; i < log.length; i++) {
    const e = log[i];
    if (!e || !REVOCATION_EVENTS.has(e.event)) continue;
    if (String(e.agent ?? '').trim() !== agent) continue;
    if ((e.principal ?? 'hero') !== principal) continue;
    return {
      index: i,
      event: e.event,
      at: typeof e.at === 'string' ? e.at : null,
      atMs: strictIsoMs(e.at),
      source: 'log-order',
    };
  }
  return null;
}

// Complete timing evaluation for one revocation entry.
export function evaluateRevocationTiming(d, rev) {
  const anchor = authorityAnchor(d);
  const position = revocationChainPosition(d, rev);
  const claimedAt = rev?.at ?? null;
  const claimedAtMs = strictIsoMs(claimedAt);
  const claimedRelation = Number.isFinite(anchor.atMs) && Number.isFinite(claimedAtMs)
    ? (claimedAtMs >= anchor.atMs ? 'post' : 'pre')
    : 'unknown';

  let effectiveRelation = 'pre'; // no anchor: revocation applies before any adjudication (legacy behavior)
  let effectiveAt = claimedAt;
  let effectiveAtMs = claimedAtMs;
  let positionSource = 'timestamp-fallback';
  if (position && Number.isFinite(anchor.index)) {
    effectiveRelation = position.index > anchor.index ? 'post' : 'pre';
    effectiveAt = position.at;
    effectiveAtMs = position.atMs;
    positionSource = 'log-order';
  } else if (Number.isFinite(anchor.atMs) && Number.isFinite(claimedAtMs)) {
    effectiveRelation = claimedAtMs >= anchor.atMs ? 'post' : 'pre';
    positionSource = position ? 'log-partial' : 'timestamp-fallback';
  } else if (position) {
    effectiveRelation = 'pre';
    positionSource = 'log-no-anchor';
  }

  const timeConflict = claimedRelation !== 'unknown' && claimedRelation !== effectiveRelation;
  const conflictKind = !timeConflict ? null
    : (effectiveRelation === 'post' && claimedRelation === 'pre' ? 'backdated' : 'forward-dated');
  return {
    ruleId: REVOCATION_POSITION_RULE_ID,
    anchor,
    position,
    claimedAt,
    claimedAtMs,
    claimedRelation,
    effectiveAt,
    effectiveAtMs,
    effectiveRelation,
    positionSource,
    timeConflict,
    conflictKind,
  };
}

export function isPostDeliveryRevocationByRule(d, rev) {
  return evaluateRevocationTiming(d, rev).effectiveRelation === 'post';
}

// Deterministic snapshot committed into verdict input for deals with revocations.
// Deals without revocations receive no additional field, preserving v0.2.10 hashes.
export function revocationChainSnapshot(d, revs) {
  const anchor = authorityAnchor(d);
  const entries = (Array.isArray(revs) ? revs : []).map((r) => {
    const ev = evaluateRevocationTiming(d, r);
    return {
      at: r?.at ?? null,
      by: r?.by ?? null,
      agent: r?.agent ?? null,
      principal: r?.principal ?? 'hero',
      ...(r?.reason ? { reason: r.reason } : {}),
      ...(r?.authorityRecordRef ? { authorityRecordRef: r.authorityRecordRef } : {}),
      positionIndex: ev.position ? ev.position.index : null,
      positionEventAt: ev.position ? ev.position.at : null,
      claimedRelation: ev.claimedRelation,
      effectiveRelation: ev.effectiveRelation,
      effectiveSource: ev.positionSource,
      timeConflict: ev.timeConflict,
      ...(ev.conflictKind ? { conflictKind: ev.conflictKind } : {}),
    };
  });
  return {
    ruleId: REVOCATION_POSITION_RULE_ID,
    rule: AUTHORITATIVE_REVOCATION_RULE,
    anchor: {
      index: Number.isFinite(anchor.index) ? anchor.index : null,
      event: anchor.event ?? null,
      at: anchor.at ?? null,
      atMs: Number.isFinite(anchor.atMs) ? anchor.atMs : null,
      source: anchor.source,
    },
    entries,
  };
}

// Offline validation of a committed revocation snapshot. Recomputes the
// claimed-vs-position relation; never trusts stored relation/timeConflict flags.
export function validateRevocationSnapshot(snapshot) {
  const errors = [];
  const entries = [];
  const conflicts = [];
  if (!isObject(snapshot)) {
    return { ok: false, errors: ['committed revocation snapshot is not an object'], entries, conflicts };
  }
  if (snapshot.ruleId && snapshot.ruleId !== REVOCATION_POSITION_RULE_ID) {
    errors.push(`unsupported revocation position rule: ${snapshot.ruleId} (expected ${REVOCATION_POSITION_RULE_ID})`);
  }
  if (!isObject(snapshot.anchor)) {
    errors.push('committed revocation snapshot is missing anchor');
  }
  if (!Array.isArray(snapshot.entries)) {
    errors.push('committed revocation snapshot is missing entries');
    return { ok: false, errors, entries, conflicts };
  }
  const anchor = isObject(snapshot.anchor) ? snapshot.anchor : {};
  const anchorIndex = Number.isFinite(anchor.index) ? anchor.index : null;
  const anchorAtMs = Number.isFinite(anchor.atMs) ? anchor.atMs : strictIsoMs(anchor.at);

  for (let i = 0; i < snapshot.entries.length; i++) {
    const raw = snapshot.entries[i];
    if (!isObject(raw)) {
      errors.push(`revocation snapshot entries[${i}] is not an object`);
      continue;
    }
    const claimedAtMs = strictIsoMs(raw.at);
    const claimedRelation = Number.isFinite(anchorAtMs) && Number.isFinite(claimedAtMs)
      ? (claimedAtMs >= anchorAtMs ? 'post' : 'pre')
      : 'unknown';
    let effectiveRelation;
    const posIndex = Number.isFinite(raw.positionIndex) ? raw.positionIndex : null;
    const posAtMs = strictIsoMs(raw.positionEventAt);
    if (anchorIndex !== null && posIndex !== null) {
      effectiveRelation = posIndex > anchorIndex ? 'post' : 'pre';
    } else if (Number.isFinite(anchorAtMs) && Number.isFinite(posAtMs)) {
      effectiveRelation = posAtMs >= anchorAtMs ? 'post' : 'pre';
    } else if (claimedRelation !== 'unknown') {
      effectiveRelation = claimedRelation;
    } else {
      effectiveRelation = 'pre';
    }

    if (raw.claimedRelation && raw.claimedRelation !== 'unknown'
      && claimedRelation !== 'unknown' && raw.claimedRelation !== claimedRelation) {
      errors.push(`revocation snapshot entries[${i}] claimedRelation does not match claimed at ${raw.at}`);
    }
    if (raw.effectiveRelation && raw.effectiveRelation !== effectiveRelation) {
      errors.push(`revocation snapshot entries[${i}] effectiveRelation does not match chain position`);
    }
    const conflict = claimedRelation !== 'unknown' && claimedRelation !== effectiveRelation;
    if (conflict) {
      const kind = effectiveRelation === 'post' && claimedRelation === 'pre' ? 'backdated' : 'forward-dated';
      const message = `revocation effective time conflicts with chain position for ${raw.agent} (${raw.principal ?? 'hero'}): `
        + `claimed ${raw.at} (${claimedRelation}) vs chain position (${effectiveRelation}); ${kind} input rejected`;
      errors.push(message);
      conflicts.push({
        index: i,
        agent: raw.agent ?? null,
        principal: raw.principal ?? 'hero',
        claimedAt: raw.at ?? null,
        claimedRelation,
        effectiveRelation,
        conflictKind: kind,
        message,
      });
    } else if (raw.timeConflict === true) {
      errors.push(`revocation snapshot entries[${i}] is marked timeConflict without a matching position conflict`);
    }
    const kind = conflict ? (effectiveRelation === 'post' && claimedRelation === 'pre' ? 'backdated' : 'forward-dated') : null;
    entries.push({
      ...raw,
      claimedRelation,
      effectiveRelation,
      timeConflict: conflict,
      conflictKind: kind,
    });
  }
  return { ok: errors.length === 0, errors, entries, conflicts, anchor, ruleId: snapshot.ruleId ?? null };
}

// Offline cross-check: the committed snapshot must still describe the supplied
// deal chain. This catches post-commit edits to the revocation list, the ordered
// log or the claimed `at` value even when a forger re-hashes the snapshot.
export function validateRevocationSnapshotAgainstDeal(snapshot, deal) {
  const errors = [];
  const conflicts = [];
  if (!isObject(snapshot) || !Array.isArray(snapshot.entries)) {
    return { ok: false, errors: ['committed revocation snapshot has no entries to bind to deal chain'], conflicts };
  }
  if (!isObject(deal)) return { ok: true, errors, conflicts };
  const normIndex = (v) => (Number.isFinite(v) ? v : null);
  const log = Array.isArray(deal.log) ? deal.log : [];
  const anchor = authorityAnchor(deal);
  const snapAnchor = isObject(snapshot.anchor) ? snapshot.anchor : {};
  const preLogExists = log.some((e) => e && (e.event === 'delivered' || e.event === 'objection'));
  const emptySnapAnchor = normIndex(snapAnchor.index) === null
    && (snapAnchor.event ?? null) === null && (snapAnchor.at ?? null) === null;
  const sameAnchor = normIndex(anchor.index) === normIndex(snapAnchor.index)
    && (anchor.event ?? null) === (snapAnchor.event ?? null)
    && (anchor.at ?? null) === (snapAnchor.at ?? null)
    && anchor.source === (snapAnchor.source ?? anchor.source);
  // A deal with no delivery/objection at commit time commits an empty anchor
  // (pre-adjudication); a later settlement/verdict anchor must not invalidate it.
  if (!sameAnchor && !(emptySnapAnchor && !preLogExists)) {
    errors.push('committed revocation anchor does not match the deal log chain position');
  }
  const dealRevs = Array.isArray(deal.authorityRevocations) ? deal.authorityRevocations : [];
  const matched = new Set();
  for (let i = 0; i < snapshot.entries.length; i++) {
    const raw = snapshot.entries[i];
    if (!isObject(raw)) continue;
    const candidates = dealRevs
      .map((r, idx) => ({ r, idx }))
      .filter(({ r, idx }) => !matched.has(idx) && isObject(r)
        && (r.agent ?? null) === (raw.agent ?? null)
        && (r.principal ?? 'hero') === (raw.principal ?? 'hero')
        && (r.by ?? null) === (raw.by ?? null));
    const picked = candidates.find(({ r }) => r.at === raw.at) ?? candidates[0] ?? null;
    if (!picked) {
      errors.push(`committed revocation snapshot entries[${i}] has no matching revocation in the deal`);
      continue;
    }
    matched.add(picked.idx);
    const rev = picked.r;
    if (rev.at !== raw.at) {
      errors.push(`committed revocation snapshot entries[${i}] claimed at does not match the deal revocation at (tampered effective time)`);
    }
    const pos = revocationChainPosition(deal, rev);
    if (normIndex(raw.positionIndex) !== (pos ? pos.index : null)
      || (raw.positionEventAt ?? null) !== (pos ? pos.at : null)) {
      errors.push(`committed revocation snapshot entries[${i}] position does not match the deal log chain position (backdated or reordered input)`);
    }
    const evDeal = evaluateRevocationTiming(deal, rev);
    if (raw.effectiveRelation !== evDeal.effectiveRelation) {
      errors.push(`committed revocation snapshot entries[${i}] effectiveRelation does not match the deal chain position`);
    }
    if (raw.claimedRelation && raw.claimedRelation !== 'unknown'
      && evDeal.claimedRelation !== 'unknown' && raw.claimedRelation !== evDeal.claimedRelation) {
      errors.push(`committed revocation snapshot entries[${i}] claimedRelation does not match the deal anchor`);
    }
    // When the snapshot was committed before any delivery/objection existed, the
    // settlement/verdict itself becomes the first anchor after commit. A
    // revocation in the same millisecond as that verdict is not a conflicting
    // claimed time (the snapshot honestly recorded claimedRelation=unknown).
    const ambiguousPreAnchorEqual = emptySnapAnchor && !preLogExists
      && evDeal.claimedRelation === 'post'
      && evDeal.claimedAtMs === evDeal.anchor.atMs
      && evDeal.position && Number.isFinite(evDeal.anchor.index)
      && evDeal.position.index < evDeal.anchor.index;
    if (evDeal.timeConflict && !ambiguousPreAnchorEqual) {
      const message = `revocation effective time conflicts with chain position for ${raw.agent} (${raw.principal ?? 'hero'}): `
        + `claimed ${raw.at} (${evDeal.claimedRelation}) vs chain position (${evDeal.effectiveRelation}); ${evDeal.conflictKind} input rejected`;
      errors.push(message);
      conflicts.push({
        index: i,
        agent: raw.agent ?? null,
        principal: raw.principal ?? 'hero',
        claimedAt: raw.at ?? null,
        claimedRelation: evDeal.claimedRelation,
        effectiveRelation: evDeal.effectiveRelation,
        conflictKind: evDeal.conflictKind,
        message,
      });
    }
  }
  if (dealRevs.length !== snapshot.entries.length) {
    errors.push(`deal has ${dealRevs.length} authority revocation(s) but committed snapshot has ${snapshot.entries.length}`);
  }
  return { ok: errors.length === 0, errors, conflicts };
}

// Explicit 4-cell outcome matrix shared with public vectors and tests.
export const REVOCATION_OUTCOME_MATRIX = {
  ruleId: REVOCATION_POSITION_RULE_ID,
  rule: AUTHORITATIVE_REVOCATION_RULE,
  cells: {
    'pre-delivery/hero': {
      title: 'Hero-side agent revoked before delivery/adjudication',
      deliveryByRevokedAgent: 'rejected',
      revokedAgentSubsequentActions: 'blocked',
      autoConfirm: 'blocked',
      releaseSettlement: 'downgraded_to_refund',
      refundTiming: 'normal_deadline_or_review_window',
      revocationRecord: 'retained_as_gate',
    },
    'pre-delivery/client': {
      title: 'Client-side agent revoked before delivery/adjudication',
      deliveryByRevokedAgent: 'not_applicable_hero_unaffected',
      revokedAgentSubsequentActions: 'blocked_for_revoked_agent_only',
      autoConfirm: 'blocked',
      releaseSettlement: 'allowed_under_original_terms',
      refundTiming: 'normal_deadline_or_review_window',
      revocationRecord: 'retained_as_gate',
    },
    'post-delivery/hero': {
      title: 'Hero-side agent revoked after delivery/adjudication anchor',
      deliveryByRevokedAgent: 'already_delivered_post_delivery_revocation_is_offline_notice',
      revokedAgentSubsequentActions: 'blocked',
      autoConfirm: 'allowed_under_original_terms',
      releaseSettlement: 'release_preserved',
      refundTiming: 'normal_deadline_or_review_window',
      revocationRecord: 'retained_as_offline_notice',
    },
    'post-delivery/client': {
      title: 'Client-side agent revoked after delivery/adjudication anchor',
      deliveryByRevokedAgent: 'not_applicable_hero_unaffected',
      revokedAgentSubsequentActions: 'blocked_for_revoked_agent_only',
      autoConfirm: 'allowed_under_original_terms',
      releaseSettlement: 'release_preserved',
      refundTiming: 'normal_deadline_or_review_window',
      revocationRecord: 'retained_as_offline_notice',
    },
  },
};
