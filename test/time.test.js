import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseTimestamp, parseSyslogTimestamp, parseRangeBoundary, isoFromMs, formatDuration,
} from '../src/time.js';

const REF_NOW = Date.parse('2026-12-30T23:59:00.000Z');

test('parseTimestamp normalizes ISO-8601 variants to UTC', () => {
  assert.deepEqual(parseTimestamp('2026-12-28T02:14:02Z'), { ms: Date.parse('2026-12-28T02:14:02Z'), iso: '2026-12-28T02:14:02.000Z' });
  // Naive timestamps are interpreted as UTC.
  assert.equal(parseTimestamp('2026-12-28 02:14:02').iso, '2026-12-28T02:14:02.000Z');
  assert.equal(parseTimestamp('2026-12-28T02:14:02').iso, '2026-12-28T02:14:02.000Z');
  // Explicit offsets are converted to UTC.
  assert.equal(parseTimestamp('2026-12-28T04:14:02+02:00').iso, '2026-12-28T02:14:02.000Z');
  assert.equal(parseTimestamp('2026-12-27T21:14:02-0500').iso, '2026-12-28T02:14:02.000Z');
  assert.equal(parseTimestamp('2026-12-28T02:14:02.123456789Z').iso, '2026-12-28T02:14:02.123Z');
  assert.equal(parseTimestamp('2026-12-28').iso, '2026-12-28T00:00:00.000Z');
  assert.equal(parseTimestamp('"2026-12-28T02:14:02Z"').iso, '2026-12-28T02:14:02.000Z');
});

test('parseTimestamp supports Windows/PowerShell US date formats including AM/PM', () => {
  assert.equal(parseTimestamp('12/28/2026 2:31:02 PM').iso, '2026-12-28T14:31:02.000Z');
  assert.equal(parseTimestamp('12/28/2026 12:05:00 AM').iso, '2026-12-28T00:05:00.000Z');
  assert.equal(parseTimestamp('12/28/2026 12:00:00 PM').iso, '2026-12-28T12:00:00.000Z');
  assert.equal(parseTimestamp('12/28/2026 02:31:02').iso, '2026-12-28T02:31:02.000Z');
  assert.equal(parseTimestamp('12/28/2026').iso, '2026-12-28T00:00:00.000Z');
  assert.equal(parseTimestamp('2026/12/28 02:31:02').iso, '2026-12-28T02:31:02.000Z');
});

test('parseTimestamp converts epoch seconds, milliseconds, microseconds, and nanoseconds', () => {
  const base = Date.parse('2026-12-28T02:14:02.000Z');
  assert.equal(parseTimestamp(base / 1000).ms, base);
  assert.equal(parseTimestamp(base).ms, base);
  assert.equal(parseTimestamp(base * 1000).ms, base);
  assert.equal(parseTimestamp(base * 1e6).ms, base);
  assert.equal(parseTimestamp(String(base / 1000)).ms, base);
  assert.equal(parseTimestamp(String(base * 1000)).ms, base);
});

test('parseTimestamp handles /Date(...)/ and RFC 2822 values', () => {
  const base = Date.parse('2026-12-28T02:14:02.000Z');
  assert.equal(parseTimestamp(`/Date(${base})/`).ms, base);
  assert.equal(parseTimestamp('Mon, 28 Dec 2026 02:14:02 GMT').ms, base);
  assert.equal(parseTimestamp('28 Dec 2026 02:14:02 +0000').ms, base);
});

test('parseTimestamp rejects invalid and out-of-range values', () => {
  for (const bad of [null, undefined, '', '   ', 'not-a-date', '2026-02-30T00:00:00Z', '2026-13-01T00:00:00Z',
    '2026-12-28T25:00:00Z', '12/32/2026 10:00:00', '12/28/2026 13:00:00 PM', '2026-12-28T02:14:02+25:00', 0, -5, 123, NaN, {}]) {
    assert.equal(parseTimestamp(bad), null, `expected null for ${String(bad)}`);
  }
});

test('parseSyslogTimestamp infers the year and rolls back across New Year', () => {
  assert.equal(parseSyslogTimestamp('Dec 28 02:14:02', REF_NOW), Date.parse('2026-12-28T02:14:02Z'));
  assert.equal(parseSyslogTimestamp('Dec  8 02:14:02', REF_NOW), Date.parse('2026-12-08T02:14:02Z'));
  // A December timestamp viewed from January belongs to the previous year.
  assert.equal(
    parseSyslogTimestamp('Dec 31 23:59:00', Date.parse('2026-01-01T00:00:00.000Z')),
    Date.parse('2025-12-31T23:59:00Z'),
  );
  // A timestamp less than two days ahead still belongs to the current year.
  assert.equal(
    parseSyslogTimestamp('Dec 31 12:00:00', Date.parse('2026-12-30T23:59:00.000Z')),
    Date.parse('2026-12-31T12:00:00Z'),
  );
  // Earlier dates in the calendar stay in the current year.
  assert.equal(
    parseSyslogTimestamp('Jan 02 00:00:00', Date.parse('2026-12-30T23:59:00.000Z')),
    Date.parse('2026-01-02T00:00:00Z'),
  );
  // Just after New Year, a late-December line is rolled back to the previous year.
  assert.equal(
    parseSyslogTimestamp('Dec 31 23:55:00', Date.parse('2026-01-01T00:10:00.000Z')),
    Date.parse('2025-12-31T23:55:00Z'),
  );
  assert.equal(parseSyslogTimestamp('Feb 30 00:00:00', REF_NOW), null);
  assert.equal(parseSyslogTimestamp('Foo 12 00:00:00', REF_NOW), null);
  assert.equal(parseSyslogTimestamp('', REF_NOW), null);
});

test('classic syslog timestamps are only parsed when allowSyslog is enabled', () => {
  assert.equal(parseTimestamp('Dec 28 02:14:02', { nowMs: REF_NOW }), null);
  const parsed = parseTimestamp('Dec 28 02:14:02', { nowMs: REF_NOW, allowSyslog: true });
  assert.equal(parsed.iso, '2026-12-28T02:14:02.000Z');
});

test('parseRangeBoundary expands date-only bounds to full UTC days', () => {
  assert.equal(parseRangeBoundary('2026-12-28', false), Date.parse('2026-12-28T00:00:00.000Z'));
  assert.equal(parseRangeBoundary('2026-12-28', true), Date.parse('2026-12-28T23:59:59.999Z'));
  assert.equal(parseRangeBoundary('2026-12-28T05:00:00Z', false), Date.parse('2026-12-28T05:00:00Z'));
  assert.equal(parseRangeBoundary('2026-12-28T05:00:00Z', true), Date.parse('2026-12-28T05:00:00Z'));
  assert.equal(parseRangeBoundary('', false), null);
  assert.equal(parseRangeBoundary('garbage', false), null);
});

test('isoFromMs and formatDuration handle edge cases', () => {
  assert.equal(isoFromMs(0), '1970-01-01T00:00:00.000Z');
  assert.equal(isoFromMs(null), null);
  assert.equal(formatDuration(undefined), '—');
  assert.equal(formatDuration(-1), '—');
  assert.equal(formatDuration(250), '250 ms');
  assert.equal(formatDuration(1500), '2s');
  assert.equal(formatDuration(90000), '1m 30s');
  assert.equal(formatDuration(3600000), '1h');
  assert.equal(formatDuration(3720000), '1h 2m');
  assert.equal(formatDuration(90000000), '1d 1h');
});
