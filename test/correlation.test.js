import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { makeContext, countRows, addInvestigation } from './helpers.js';
import { correlateEvents, correlateInvestigation, INDICATOR_DEFS } from '../src/correlation/engine.js';

const T0 = Date.parse('2026-12-28T02:00:00.000Z');
const MIN = 60000;

/** Build a correlation input row at an offset (milliseconds) from T0. */
function ev(id, offsetMs, partial = {}) {
  return {
    id,
    ts_ms: T0 + offsetMs,
    source_ip: null,
    destination_ip: null,
    username: null,
    hostname: null,
    event_type: null,
    ...partial,
  };
}

let fpSeq = 0;
function insertEvent(db, investigationId, { tsMs, ...cols }) {
  fpSeq += 1;
  const info = db.prepare(`
    INSERT INTO events (investigation_id, fingerprint, timestamp, ts_ms, source_type, source_ip, destination_ip, username,
      hostname, event_type, raw, ingested_at, fields_json)
    VALUES (?, ?, ?, ?, 'test', ?, ?, ?, ?, ?, ?, '2026-12-30T00:00:00.000Z', '{}')
  `).run(
    investigationId, crypto.randomUUID(), new Date(tsMs).toISOString(), tsMs,
    cols.source_ip ?? null, cols.destination_ip ?? null, cols.username ?? null, cols.hostname ?? null,
    cols.event_type ?? null, cols.raw ?? `synthetic event ${fpSeq}`,
  );
  return Number(info.lastInsertRowid);
}

// ---------------------------------------------------------------------------
// Pure correlation algorithm
// ---------------------------------------------------------------------------

test('correlateEvents builds one link per event pair with normalised indicator values and weighted strength', () => {
  const links = correlateEvents([
    ev(1, 0, { username: 'Alice', hostname: 'Web-01', event_type: 'authentication' }),
    ev(2, 30 * 1000, { username: ' alice ', hostname: 'web-01', event_type: 'AUTHENTICATION' }),
  ]);
  assert.equal(links.length, 1);
  const link = links[0];
  assert.equal(link.event_a_id, 1);
  assert.equal(link.event_b_id, 2);
  assert.equal(link.delta_ms, 30000);
  assert.deepEqual(link.indicators, [
    { type: 'username', value: 'alice', weight: 5 },
    { type: 'hostname', value: 'web-01', weight: 2 },
    { type: 'event_type', value: 'authentication', weight: 1 },
  ], 'indicators follow INDICATOR_DEFS order, lowercased and trimmed, without duplicates');
  assert.equal(link.weight, 8);
  assert.equal(link.strength, 4, 'ceil(8 / 2)');
  assert.deepEqual(Object.keys(link).sort(), ['delta_ms', 'event_a_id', 'event_b_id', 'indicators', 'strength', 'weight']);
  assert.equal(link._seen, undefined, 'internal bookkeeping must not leak');
});

test('correlateEvents maps indicator weights to strengths and merges multiple shared indicators into one link', () => {
  const single = (partial) => {
    const res = correlateEvents([ev(1, 0, partial), ev(2, 1000, partial)]);
    assert.equal(res.length, 1);
    return res[0];
  };
  const byEventType = single({ event_type: 'network' });
  assert.equal(byEventType.weight, 1);
  assert.equal(byEventType.strength, 1, 'weight 1 -> ceil(0.5) = 1');
  const byHost = single({ hostname: 'web-01' });
  assert.equal(byHost.weight, 2);
  assert.equal(byHost.strength, 1, 'weight 2 -> ceil(1) = 1');
  const bySource = single({ source_ip: '203.0.113.45' });
  assert.equal(bySource.weight, 4);
  assert.equal(bySource.strength, 2);
  const byDestination = single({ destination_ip: '10.20.1.10' });
  assert.equal(byDestination.weight, 4);
  assert.equal(byDestination.strength, 2);
  const byUser = single({ username: 'alice' });
  assert.equal(byUser.weight, 5);
  assert.equal(byUser.strength, 3, 'weight 5 -> ceil(2.5) = 3');

  // Two indicators: username 5 + hostname 2 = 7 -> ceil(3.5) = 4.
  const two = correlateEvents([
    ev(1, 0, { username: 'alice', hostname: 'web-01' }),
    ev(2, 5000, { username: 'alice', hostname: 'web-01' }),
  ]);
  assert.equal(two.length, 1);
  assert.equal(two[0].weight, 7);
  assert.equal(two[0].strength, 4);

  // All five indicator types: 4 + 4 + 5 + 2 + 1 = 16 -> capped at 5.
  const all = correlateEvents([
    ev(1, 0, { source_ip: '203.0.113.45', destination_ip: '10.20.1.10', username: 'alice', hostname: 'web-01', event_type: 'authentication' }),
    ev(2, 1000, { source_ip: '203.0.113.45', destination_ip: '10.20.1.10', username: 'alice', hostname: 'web-01', event_type: 'authentication' }),
  ]);
  assert.equal(all.length, 1);
  assert.equal(all[0].weight, 16);
  assert.equal(all[0].strength, 5, 'strength is capped at 5');
  assert.deepEqual(all[0].indicators.map((i) => i.type), ['source_ip', 'destination_ip', 'username', 'hostname', 'event_type']);

  // Matching values across different indicator types never correlate (source IP "alice" vs username "alice").
  assert.deepEqual(correlateEvents([
    ev(1, 0, { source_ip: 'alice' }),
    ev(2, 1000, { username: 'alice' }),
  ]), []);
});

test('correlateEvents links every qualifying pair among a group and sorts by time distance then weight', () => {
  const events = [
    ev(1, 0, { username: 'alice' }),
    ev(2, 60 * 1000, { username: 'alice' }),
    ev(3, 120 * 1000, { username: 'alice' }),
  ];
  const links = correlateEvents(events);
  assert.equal(links.length, 3);
  const pairs = links.map((l) => `${l.event_a_id}->${l.event_b_id}:${l.delta_ms}`).sort();
  assert.deepEqual(pairs, ['1->2:60000', '1->3:120000', '2->3:60000']);
  // Sorted by delta_ms ascending; the two 60s links tie and both have weight 5.
  assert.deepEqual(links.map((l) => l.delta_ms), [60000, 60000, 120000]);
  assert.ok(links.every((l) => l.weight === 5 && l.strength === 3));

  // Within the same time distance, higher-weight links sort first.
  const mixed = correlateEvents([
    ev(1, 0, { hostname: 'web-01', username: 'alice' }),
    ev(2, 10 * 1000, { hostname: 'web-01', username: 'alice' }),
    ev(3, 10 * 1000, { username: 'alice' }),
  ]);
  // Pairs: 1-2 share username+hostname (weight 7, delta 10s); 2-3 share username only (weight 5, delta 0); 1-3 share username only (weight 5, delta 10s).
  assert.deepEqual(mixed.map((l) => `${l.event_a_id}->${l.event_b_id}:${l.weight}:${l.delta_ms}`), [
    '2->3:5:0', '1->2:7:10000', '1->3:5:10000',
  ]);
});

test('correlateEvents orders unsorted input by time and id, including simultaneous events', () => {
  const unsorted = [
    ev(3, 20 * 1000, { username: 'alice' }),
    ev(2, 0, { username: 'alice' }),
    ev(1, 0, { username: 'alice' }),
  ];
  const links = correlateEvents(unsorted);
  // Sorted: event 1 (t0), event 2 (t0), event 3 (t+20s).
  assert.deepEqual(links.map((l) => `${l.event_a_id}->${l.event_b_id}:${l.delta_ms}`).sort(), [
    '1->2:0', '1->3:20000', '2->3:20000',
  ]);
  // The input array is not mutated.
  assert.deepEqual(unsorted.map((e) => e.id), [3, 2, 1]);
});

test('correlateEvents enforces the time window precisely and honours custom windowMinutes', () => {
  // Default window is 30 minutes; the boundary (exactly 30 minutes) is inside the window.
  const atBoundary = correlateEvents([
    ev(1, 0, { username: 'alice' }),
    ev(2, 30 * MIN, { username: 'alice' }),
  ]);
  assert.equal(atBoundary.length, 1);
  assert.equal(atBoundary[0].delta_ms, 30 * MIN);

  // One millisecond beyond the window is excluded.
  assert.deepEqual(correlateEvents([
    ev(1, 0, { username: 'alice' }),
    ev(2, 30 * MIN + 1, { username: 'alice' }),
  ]), []);

  // A custom window is applied instead of the 30 minute default.
  assert.equal(correlateEvents([ev(1, 0, { username: 'alice' }), ev(2, 5 * MIN, { username: 'alice' })], { windowMinutes: 5 }).length, 1);
  assert.deepEqual(correlateEvents([ev(1, 0, { username: 'alice' }), ev(2, 5 * MIN + 1, { username: 'alice' })], { windowMinutes: 5 }), []);
  assert.deepEqual(correlateEvents([ev(1, 0, { username: 'alice' }), ev(2, 12 * MIN, { username: 'alice' })], { windowMinutes: 10 }), []);

  // A chain where each hop is inside the window: the first and last events are still outside each other's window.
  const chain = correlateEvents([
    ev(1, 0, { username: 'alice' }),
    ev(2, 20 * MIN, { username: 'alice' }),
    ev(3, 40 * MIN, { username: 'alice' }),
    ev(4, 60 * MIN, { username: 'alice' }),
  ]);
  assert.deepEqual(chain.map((l) => `${l.event_a_id}->${l.event_b_id}`), ['1->2', '2->3', '3->4']);

  // Invalid window values fall back to the 30 minute default rather than disabling correlation.
  const fallback = correlateEvents([ev(1, 0, { username: 'alice' }), ev(2, 30 * MIN, { username: 'alice' })], { windowMinutes: 0 });
  assert.equal(fallback.length, 1);
  const negative = correlateEvents([ev(1, 0, { username: 'alice' }), ev(2, 60 * 1000, { username: 'alice' })], { windowMinutes: -5 });
  assert.equal(negative.length, 1);
});

test('correlateEvents ignores empty, placeholder, and missing indicator values', () => {
  const placeholderEvents = [
    ev(1, 0, { username: '-', source_ip: '*', hostname: '', event_type: '   ', destination_ip: null }),
    ev(2, 1000, { username: '-', source_ip: '*', hostname: '', event_type: '   ', destination_ip: undefined }),
  ];
  assert.deepEqual(correlateEvents(placeholderEvents), []);

  // Each placeholder on one side only must not create a shared value.
  assert.deepEqual(correlateEvents([
    ev(1, 0, { username: '-' }),
    ev(2, 1000, { username: null }),
  ]), []);

  // A placeholder does not hide real shared indicators on the same events.
  const real = correlateEvents([
    ev(1, 0, { username: '-', hostname: 'web-01' }),
    ev(2, 1000, { username: '*', hostname: 'web-01' }),
  ]);
  assert.equal(real.length, 1);
  assert.deepEqual(real[0].indicators, [{ type: 'hostname', value: 'web-01', weight: 2 }]);

  // Events with only distinct values produce no links.
  assert.deepEqual(correlateEvents([
    ev(1, 0, { username: 'alice', hostname: 'web-01', source_ip: '10.0.0.1' }),
    ev(2, 1000, { username: 'bob', hostname: 'web-02', source_ip: '10.0.0.2' }),
  ]), []);
  assert.deepEqual(correlateEvents([]), []);
});

test('correlateEvents bounds prior neighbours per indicator to keep dense clusters tractable', () => {
  // Default prior is 8: with ten events sharing a username, the 10th event links only to the 8 most recent priors.
  const events = Array.from({ length: 10 }, (_, i) => ev(i + 1, i * 1000, { username: 'alice' }));
  const links = correlateEvents(events);
  const expectedPairs = 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8 + 8;
  assert.equal(links.length, expectedPairs);
  const lastEventLinks = links.filter((l) => l.event_b_id === 10).map((l) => l.event_a_id).sort((a, b) => a - b);
  assert.deepEqual(lastEventLinks, [2, 3, 4, 5, 6, 7, 8, 9], 'oldest event (id 1) is outside the prior window for event 10');
  assert.equal(new Set(links.map((l) => `${l.event_a_id}|${l.event_b_id}`)).size, links.length, 'no duplicate pairs');

  // Custom prior of 2 keeps each event linked to at most its two most recent predecessors.
  const custom = correlateEvents(events.slice(0, 5), { indicators: [{ type: 'username', weight: 5, prior: 2 }] });
  assert.equal(custom.length, 7);
  assert.deepEqual(custom.filter((l) => l.event_b_id === 5).map((l) => l.event_a_id).sort(), [3, 4]);
  assert.deepEqual(custom.filter((l) => l.event_b_id === 2).map((l) => l.event_a_id), [1]);

  // Without the prior limit, ten events would form 45 pairs; the bounded algorithm produces 44.
  assert.ok(links.length < 45);
});

test('correlateEvents bounds total links and links per indicator value', () => {
  // maxLinks is clamped to a minimum of 50. Eleven events on one username would form 55 pairs.
  const eleven = Array.from({ length: 11 }, (_, i) => ev(i + 1, i * 1000, { username: 'alice', hostname: 'web-01', event_type: 'authentication' }));
  const capped = correlateEvents(eleven, { maxLinks: 50 });
  assert.equal(capped.length, 50);
  assert.ok(capped.every((l) => l.indicators.every((ind) => ind.type === 'username')), 'once the link budget is exhausted no further indicators are processed');
  const tiny = correlateEvents(eleven, { maxLinks: 5 });
  assert.equal(tiny.length, 50, 'maxLinks below 50 is raised to 50');
  // With room for 60 links the per-indicator prior bound (8) still caps the username pairs at
  // 1+2+...+8+8+8 = 52, so the link budget is never the only thing keeping the graph bounded.
  const roomy = correlateEvents(eleven, { maxLinks: 60 });
  assert.equal(roomy.length, 52);
  // Hostname and event_type reuse the same event pairs but only reach back 5 and 3 priors, so they
  // enrich the most recent links: 1+2+...+8+8... links gain hostname (40) and 1+2+3*8 gain event_type (27).
  assert.equal(roomy.filter((l) => l.indicators.some((i) => i.type === 'hostname')).length, 40);
  assert.equal(roomy.filter((l) => l.indicators.some((i) => i.type === 'event_type')).length, 27);
  assert.equal(roomy.filter((l) => l.indicators.length === 3).length, 27);
  assert.ok(roomy.every((l) => l.weight >= 5));

  // Per-value limit: 6 events normally form 15 pairs, but maxLinksPerValue 10 stops after 10 links.
  const six = Array.from({ length: 6 }, (_, i) => ev(i + 1, i * 1000, { username: 'alice' }));
  const perValue = correlateEvents(six, { maxLinksPerValue: 10 });
  assert.equal(perValue.length, 10);
  assert.equal(perValue.filter((l) => l.event_b_id === 6).length, 0, 'sixth event gets no links once the per-value budget is spent');
  // Values below 10 are clamped up to 10.
  const perValueDef = correlateEvents(six, { indicators: [{ type: 'username', weight: 5, maxLinksPerValue: 3 }] });
  assert.equal(perValueDef.length, 10);
  // The limit applies per indicator value, not globally: a second username still gets links.
  const twoNames = [
    ...six,
    ...Array.from({ length: 3 }, (_, i) => ev(100 + i, 30 * 1000 + i * 1000, { username: 'bob' })),
  ];
  const perName = correlateEvents(twoNames, { maxLinksPerValue: 10 });
  // alice: 10 links; bob: 1 + 2 = 3 links (3 events), nothing shared across names (different event ids/values only).
  assert.equal(perName.length, 13);
  assert.equal(perName.filter((l) => l.indicators.some((i) => i.value === 'bob')).length, 3);
});

test('correlateEvents supports custom indicator definitions', () => {
  // Only the configured indicator type is used; custom weight drives strength.
  const links = correlateEvents([
    ev(1, 0, { username: 'alice', hostname: 'web-01' }),
    ev(2, 1000, { username: 'alice', hostname: 'web-01' }),
  ], { indicators: [{ type: 'hostname', weight: 3, prior: 1 }] });
  assert.equal(links.length, 1);
  assert.deepEqual(links[0].indicators, [{ type: 'hostname', value: 'web-01', weight: 3 }]);
  assert.equal(links[0].weight, 3);
  assert.equal(links[0].strength, 2, 'ceil(3 / 2)');

  // Weight values must be numeric for custom definitions; the default catalogue is exported for reuse.
  assert.deepEqual(INDICATOR_DEFS.map((d) => d.type), ['source_ip', 'destination_ip', 'username', 'hostname', 'event_type']);
  assert.ok(INDICATOR_DEFS.every((d) => d.weight > 0 && d.prior > 0));
});

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

test('correlateInvestigation persists links, uses the investigation window, and replaces links on rerun', async () => {
  const ctx = await makeContext();
  try {
    const base = T0;
    const e1 = insertEvent(ctx.db, ctx.inv.id, { tsMs: base, username: 'alice', hostname: 'web-01' });
    const e2 = insertEvent(ctx.db, ctx.inv.id, { tsMs: base + 5 * MIN, username: 'alice', hostname: 'web-01' });
    const e3 = insertEvent(ctx.db, ctx.inv.id, { tsMs: base + 10 * MIN, username: 'alice' });
    const e4 = insertEvent(ctx.db, ctx.inv.id, { tsMs: base + 60 * MIN, username: 'alice' });

    const first = correlateInvestigation(ctx.db, ctx.inv.id, { config: ctx.config });
    assert.deepEqual(first, {
      investigation_id: ctx.inv.id, window_minutes: 30, events_considered: 4, links_created: 3,
    });
    // Pairs inside 30 minutes: 1-2 (5m), 1-3 (10m), 2-3 (5m). Event 4 is 50 minutes after event 3,
    // so it falls outside the window and produces no links at all.
    const rows = ctx.db.prepare('SELECT * FROM event_links WHERE investigation_id = ? ORDER BY event_a_id, event_b_id').all(ctx.inv.id);
    assert.equal(rows.length, 3);
    const pairs = rows.map((r) => `${r.event_a_id}->${r.event_b_id}`).sort();
    assert.deepEqual(pairs, [`${e1}->${e2}`, `${e1}->${e3}`, `${e2}->${e3}`].sort());
    const firstRow = rows.find((r) => r.event_a_id === e1 && r.event_b_id === e2);
    assert.ok(firstRow);
    assert.equal(firstRow.weight, 7, 'username 5 + hostname 2');
    assert.equal(firstRow.delta_ms, 5 * MIN);
    assert.deepEqual(JSON.parse(firstRow.indicators_json), [
      { type: 'username', value: 'alice', weight: 5 },
      { type: 'hostname', value: 'web-01', weight: 2 },
    ]);
    const row13 = rows.find((r) => r.event_a_id === e1 && r.event_b_id === e3);
    assert.equal(row13.weight, 5, 'only username is shared with e3');
    assert.equal(row13.delta_ms, 10 * MIN);
    // e4 at +60m: e3 is 50 minutes earlier -> outside window; nothing links to it.
    assert.equal(rows.filter((r) => r.event_b_id === e4).length, 0);

    // Rerunning with the same settings is idempotent (links are replaced, not duplicated).
    const again = correlateInvestigation(ctx.db, ctx.inv.id, { config: ctx.config });
    assert.equal(again.links_created, 3);
    assert.equal(countRows(ctx.db, 'event_links', 'WHERE investigation_id = ?', [ctx.inv.id]), 3);

    // Explicit window override persists to the investigation and changes which pairs qualify.
    const narrowed = correlateInvestigation(ctx.db, ctx.inv.id, { windowMinutes: 7, config: ctx.config });
    assert.equal(narrowed.window_minutes, 7);
    assert.equal(narrowed.links_created, 2, 'only the 5 minute pairs (1-2, 2-3) remain inside a 7 minute window');
    assert.equal(ctx.db.prepare('SELECT correlation_window_minutes FROM investigations WHERE id = ?').get(ctx.inv.id).correlation_window_minutes, 7);
    assert.equal(countRows(ctx.db, 'event_links', 'WHERE investigation_id = ?', [ctx.inv.id]), 2);
    assert.equal(ctx.db.prepare('SELECT COUNT(*) AS n FROM event_links WHERE investigation_id = ? AND delta_ms > ?').get(ctx.inv.id, 7 * MIN).n, 0);

    // Omitting windowMinutes reuses the investigation's stored window.
    const stored = correlateInvestigation(ctx.db, ctx.inv.id, { config: ctx.config });
    assert.equal(stored.window_minutes, 7);
    assert.equal(stored.links_created, 2);

    // Widening the window again restores the extra pairs.
    const wide = correlateInvestigation(ctx.db, ctx.inv.id, { windowMinutes: 55, config: ctx.config });
    assert.equal(wide.links_created, 5, 'all pairs within 55 minutes: 1-2, 1-3, 2-3, 2-4 (exactly 55m) and 3-4');
    assert.equal(countRows(ctx.db, 'event_links', 'WHERE investigation_id = ?', [ctx.inv.id]), 5);
    assert.equal(countRows(ctx.db, 'event_links', 'WHERE investigation_id = ? AND event_a_id = ? AND event_b_id = ?', [ctx.inv.id, e1, e4]), 0, 'the 1-4 pair is 60 minutes apart and stays unlinked');
  } finally {
    ctx.cleanup();
  }
});

test('correlateInvestigation keeps investigations isolated, handles empty/missing ones, and respects bounds', async () => {
  const ctx = await makeContext();
  try {
    // Missing investigation returns null and writes nothing.
    assert.equal(correlateInvestigation(ctx.db, 'inv_missing'), null);
    assert.equal(countRows(ctx.db, 'event_links'), 0);

    // Empty investigation correlates cleanly.
    const empty = correlateInvestigation(ctx.db, ctx.inv.id, { config: ctx.config });
    assert.equal(empty.links_created, 0);
    assert.equal(empty.events_considered, 0);

    // Two investigations with identical-looking events: links never cross investigation boundaries.
    const other = addInvestigation(ctx, 'Other');
    const a1 = insertEvent(ctx.db, ctx.inv.id, { tsMs: T0, username: 'alice' });
    const a2 = insertEvent(ctx.db, ctx.inv.id, { tsMs: T0 + 1000, username: 'alice' });
    const b1 = insertEvent(ctx.db, other.id, { tsMs: T0, username: 'alice' });
    const b2 = insertEvent(ctx.db, other.id, { tsMs: T0 + 1000, username: 'alice' });
    const r1 = correlateInvestigation(ctx.db, ctx.inv.id, { config: ctx.config });
    const r2 = correlateInvestigation(ctx.db, other.id, { config: ctx.config });
    assert.equal(r1.links_created, 1);
    assert.equal(r2.links_created, 1);
    // node:sqlite rows are null-prototype objects, so copy into plain objects before deep comparison.
    const pairs = (investigationId) => ctx.db.prepare('SELECT event_a_id, event_b_id FROM event_links WHERE investigation_id = ?')
      .all(investigationId).map((r) => ({ event_a_id: r.event_a_id, event_b_id: r.event_b_id }));
    assert.deepEqual(pairs(ctx.inv.id), [{ event_a_id: a1, event_b_id: a2 }]);
    assert.deepEqual(pairs(other.id), [{ event_a_id: b1, event_b_id: b2 }]);

    // The per-indicator prior bound keeps dense clusters small: ten events sharing one username form
    // 1+2+...+8+8 = 44 pairs (plus the one alice pair) even though maxLinks would allow 50.
    for (let i = 0; i < 10; i++) insertEvent(ctx.db, ctx.inv.id, { tsMs: T0 + 2000 + i * 1000, username: 'dense' });
    const bounded = correlateInvestigation(ctx.db, ctx.inv.id, { config: ctx.config, maxLinks: 50 });
    assert.equal(bounded.links_created, 45);
    assert.equal(countRows(ctx.db, 'event_links', 'WHERE investigation_id = ?', [ctx.inv.id]), 45);
    // Every linked pair respects the 30 minute window.
    assert.equal(countRows(ctx.db, 'event_links', 'WHERE investigation_id = ? AND delta_ms > ?', [ctx.inv.id, 30 * MIN]), 0);
    // The other investigation's links were untouched.
    assert.equal(countRows(ctx.db, 'event_links', 'WHERE investigation_id = ?', [other.id]), 1);
  } finally {
    ctx.cleanup();
  }
});
