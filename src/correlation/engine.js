import { nowIso } from '../util.js';

export const INDICATOR_DEFS = [
  { type: 'source_ip', weight: 4, prior: 8 },
  { type: 'destination_ip', weight: 4, prior: 8 },
  { type: 'username', weight: 5, prior: 8 },
  { type: 'hostname', weight: 2, prior: 5 },
  { type: 'event_type', weight: 1, prior: 3 },
];

function indicatorValue(event, type) {
  let v = event[type];
  if (v === null || v === undefined) return null;
  v = String(v).trim();
  if (!v || v === '-' || v === '*') return null;
  return v.toLowerCase();
}

/**
 * Build bounded, time-windowed correlation links between events that share indicators.
 * Each event links only to the most recent prior events per indicator, which keeps work bounded
 * even on large imports while still surfacing local investigative context.
 */
export function correlateEvents(events, opts = {}) {
  const windowMs = Math.max(1, Number(opts.windowMinutes) || 30) * 60000;
  const maxLinks = Math.max(50, Number(opts.maxLinks) || 5000);
  const maxLinksPerValue = Math.max(10, Number(opts.maxLinksPerValue) || 300);
  const defs = (opts.indicators || INDICATOR_DEFS).map((d) => ({
    ...d,
    prior: Math.max(1, Number(d.prior) || 6),
    maxLinks: Math.max(10, Number(d.maxLinksPerValue) || maxLinksPerValue),
  }));
  const sorted = [...events].sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);
  const pairMap = new Map();

  for (const def of defs) {
    const queues = new Map(); // value -> { items: [], linksAdded: number }
    for (const current of sorted) {
      if (pairMap.size >= maxLinks) break;
      const value = indicatorValue(current, def.type);
      if (!value) continue;
      let state = queues.get(value);
      if (!state) {
        state = { items: [], linksAdded: 0 };
        queues.set(value, state);
      }
      // Drop events outside the time window.
      while (state.items.length && current.ts_ms - state.items[0].ts_ms > windowMs) state.items.shift();
      if (state.linksAdded < def.maxLinks) {
        const prior = state.items.slice(-def.prior);
        for (const prev of prior) {
          if (pairMap.size >= maxLinks) break;
          const key = `${prev.id}|${current.id}`;
          let link = pairMap.get(key);
          if (!link) {
            link = { event_a_id: prev.id, event_b_id: current.id, delta_ms: current.ts_ms - prev.ts_ms, weight: 0, indicators: [], _seen: new Set() };
            pairMap.set(key, link);
          }
          const indKey = `${def.type}:${value}`;
          if (!link._seen.has(indKey)) {
            link._seen.add(indKey);
            link.indicators.push({ type: def.type, value, weight: def.weight });
            link.weight += def.weight;
          }
          state.linksAdded++;
          if (state.linksAdded >= def.maxLinks) break;
        }
      }
      state.items.push(current);
      if (state.items.length > def.prior * 4) state.items.splice(0, state.items.length - def.prior * 4);
    }
  }

  const links = [...pairMap.values()].map(({ _seen, ...link }) => ({
    ...link,
    strength: Math.min(5, Math.max(1, Math.ceil(link.weight / 2))),
  }));
  links.sort((a, b) => a.delta_ms - b.delta_ms || b.weight - a.weight);
  return links;
}

export function correlateInvestigation(db, investigationId, opts = {}) {
  const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(investigationId);
  if (!inv) return null;
  const windowMinutes = Math.max(1, Number(opts.windowMinutes) || Number(inv.correlation_window_minutes) || 30);
  const rows = db.prepare(`
    SELECT id, ts_ms, source_ip, destination_ip, username, hostname, event_type
    FROM events WHERE investigation_id = ? ORDER BY ts_ms, id
  `).all(investigationId);
  const links = correlateEvents(rows, {
    windowMinutes,
    maxLinks: opts.maxLinks,
    maxLinksPerValue: opts.maxLinksPerValue,
  });
  const ts = nowIso(opts.config || null);
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('DELETE FROM event_links WHERE investigation_id = ?').run(investigationId);
    const insert = db.prepare(`
      INSERT OR IGNORE INTO event_links (investigation_id, event_a_id, event_b_id, indicators_json, weight, delta_ms)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const link of links) {
      insert.run(investigationId, link.event_a_id, link.event_b_id, JSON.stringify(link.indicators), link.weight, link.delta_ms);
    }
    db.prepare('UPDATE investigations SET correlation_window_minutes = ?, updated_at = ? WHERE id = ?').run(windowMinutes, ts, investigationId);
    db.exec('COMMIT');
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  }
  return { investigation_id: investigationId, window_minutes: windowMinutes, events_considered: rows.length, links_created: links.length };
}
