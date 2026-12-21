// Relays changed over time: probe first, keep what actually answers.
import { fetchEvents, DEFAULT_RELAYS } from './relay.js';

export async function probeRelays(candidates = DEFAULT_RELAYS, timeoutMs = 3000) {
  const list = [...new Set(candidates.map(String))];
  const out = await fetchEvents({
    relays: list,
    filter: { kinds: [1], limit: 0 },
    timeoutMs,
  });
  const working = [];
  const results = [];
  for (const r of out.results) {
    results.push(r);
    if (!r.error) working.push(r.relay);
  }
  return { working, results };
}
