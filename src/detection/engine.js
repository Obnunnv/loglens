import crypto from 'node:crypto';
import { hydrateEvent, listRules, getInvestigation } from '../db.js';
import { nowIso, clamp, SEVERITY_RANK } from '../util.js';
import { RULE_MAP } from './rules/index.js';
import { collectEntities } from './helpers.js';
import { correlateInvestigation } from '../correlation/engine.js';

const EVENT_COLUMNS = `
  id, investigation_id, import_id, fingerprint, timestamp, ts_ms, timestamp_raw, source_type, source,
  hostname, username, actor, target_user, source_ip, destination_ip, source_port, destination_port,
  action, outcome, event_type, severity, event_id, logon_type, process_name, command, service_name,
  message, fields_json, review_status, reviewed_at, ingested_at, line_number
`;

export function loadInvestigationEvents(db, investigationId) {
  const rows = db.prepare(`SELECT ${EVENT_COLUMNS} FROM events WHERE investigation_id = ? ORDER BY ts_ms, id`).all(investigationId);
  return rows.map((row) => hydrateEvent(row, { includeRaw: false }));
}

function signatureFor(ruleId, eventIds) {
  return crypto.createHash('sha256').update(`${ruleId}|${eventIds.join(',')}`).digest('hex');
}

/**
 * Run all enabled detection rules for one investigation and reconcile stored detections.
 * Existing triage status is preserved when a finding's rule + evidence signature is unchanged.
 */
export function runDetection(db, investigationId, opts = {}) {
  const inv = getInvestigation(db, investigationId);
  if (!inv) return null;
  const started = Date.now();
  const ts = nowIso(opts.config || null);
  const events = loadInvestigationEvents(db, investigationId);
  const eventById = new Map(events.map((e) => [e.id, e]));
  const rules = listRules(db);
  const errors = [];
  const results = [];
  let created = 0;
  let updated = 0;
  let removed = 0;

  db.exec('BEGIN IMMEDIATE');
  try {
    const existingRows = db.prepare('SELECT * FROM detections WHERE investigation_id = ?').all(investigationId);
    const existingByRule = new Map();
    for (const row of existingRows) {
      if (!existingByRule.has(row.rule_id)) existingByRule.set(row.rule_id, new Map());
      existingByRule.get(row.rule_id).set(row.signature, row);
    }
    const insertDetection = db.prepare(`
      INSERT INTO detections (investigation_id, rule_id, rule_name, severity, confidence, priority_score, priority_label, status,
        title, description, explanation, evidence_summary, entities_json, first_seen, first_seen_ms, last_seen, last_seen_ms,
        event_count, signature, created_at, updated_at, triaged_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
    `);
    const updateDetection = db.prepare(`
      UPDATE detections SET rule_name = ?, severity = ?, confidence = ?, priority_score = ?, priority_label = ?, title = ?,
        description = ?, explanation = ?, evidence_summary = ?, entities_json = ?, first_seen = ?, first_seen_ms = ?,
        last_seen = ?, last_seen_ms = ?, event_count = ?, updated_at = ? WHERE id = ?
    `);
    const deleteDetection = db.prepare('DELETE FROM detections WHERE id = ?');
    const deleteLinks = db.prepare('DELETE FROM detection_events WHERE detection_id = ?');
    const insertLink = db.prepare('INSERT OR IGNORE INTO detection_events (detection_id, event_id, role, sequence) VALUES (?, ?, ?, ?)');

    for (const rule of rules) {
      const existing = existingByRule.get(rule.id) || new Map();
      if (!rule.enabled) {
        // Disabled rules do not produce findings; remove their previous findings so counts stay truthful.
        for (const row of existing.values()) {
          deleteDetection.run(row.id);
          removed++;
        }
        results.push({ rule_id: rule.id, enabled: false, findings: 0 });
        continue;
      }
      const def = RULE_MAP.get(rule.id);
      if (!def) {
        errors.push({ rule_id: rule.id, message: 'No implementation found for configured rule.' });
        results.push({ rule_id: rule.id, enabled: true, findings: 0, error: true });
        continue;
      }
      let findings;
      try {
        findings = def.run({ events, config: rule.config, investigation: inv, rule, nowMs: Date.now() }) || [];
      } catch (err) {
        errors.push({ rule_id: rule.id, message: err.message });
        results.push({ rule_id: rule.id, enabled: true, findings: 0, error: true });
        continue; // Preserve previous detections for a rule that failed to execute.
      }

      const keptIds = new Set();
      const seenSignatures = new Set();
      let ruleFindings = 0;
      for (const finding of findings) {
        const evidence = [];
        const seenEvents = new Set();
        for (const e of finding.events || []) {
          const id = typeof e === 'object' ? e.id : e;
          if (!eventById.has(id) || seenEvents.has(id)) continue;
          seenEvents.add(id);
          evidence.push(eventById.get(id));
        }
        if (!evidence.length) continue;
        evidence.sort((a, b) => a.ts_ms - b.ts_ms || a.id - b.id);
        const signature = signatureFor(rule.id, evidence.map((e) => e.id));
        if (seenSignatures.has(signature)) continue;
        seenSignatures.add(signature);

        const severity = Object.prototype.hasOwnProperty.call(SEVERITY_RANK, finding.severity) ? finding.severity : rule.severity;
        const confidence = clamp(Math.round(Number(finding.confidence) || rule.confidence), 5, 99);
        const priorityScore = Math.round(Number(finding.priority_score) || 0);
        const priorityLabel = finding.priority_label || 'P4 – Low';
        const entities = finding.entities || collectEntities(evidence);
        const first = evidence[0];
        const last = evidence[evidence.length - 1];
        const fields = [
          rule.name, severity, confidence, priorityScore, priorityLabel, finding.title || rule.name,
          rule.description, finding.explanation || '', finding.evidence_summary || `${evidence.length} supporting event(s).`,
          JSON.stringify(entities), first.timestamp, first.ts_ms, last.timestamp, last.ts_ms, evidence.length,
        ];
        const prev = existing.get(signature);
        let detectionId;
        if (prev) {
          updateDetection.run(...fields, ts, prev.id);
          detectionId = prev.id;
          updated++;
        } else {
          const info = insertDetection.run(
            investigationId, rule.id, ...fields.slice(0, 17), signature, ts, ts,
          );
          detectionId = Number(info.lastInsertRowid);
          created++;
        }
        deleteLinks.run(detectionId);
        evidence.forEach((e, idx) => {
          insertLink.run(detectionId, e.id, idx === 0 ? 'trigger' : 'supporting', idx);
        });
        keptIds.add(detectionId);
        ruleFindings++;
      }
      for (const row of existing.values()) {
        if (!keptIds.has(row.id)) {
          deleteDetection.run(row.id);
          removed++;
        }
      }
      results.push({ rule_id: rule.id, enabled: true, findings: ruleFindings });
    }
    db.exec('COMMIT');
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  }

  return {
    investigation_id: investigationId,
    ran_at: ts,
    duration_ms: Date.now() - started,
    events_considered: events.length,
    rules_total: rules.length,
    rules_enabled: rules.filter((r) => r.enabled).length,
    findings: results.reduce((sum, r) => sum + (r.findings || 0), 0),
    created,
    updated,
    removed,
    errors,
    results,
  };
}

export function runInvestigationAnalysis(db, investigationId, opts = {}) {
  const detection = runDetection(db, investigationId, opts);
  if (!detection) return null;
  const correlation = correlateInvestigation(db, investigationId, {
    windowMinutes: opts.windowMinutes,
    config: opts.config,
  });
  return { detection, correlation };
}

export function runAllInvestigations(db, opts = {}) {
  const invs = db.prepare('SELECT id FROM investigations ORDER BY created_at').all();
  const results = [];
  for (const inv of invs) {
    results.push(runInvestigationAnalysis(db, inv.id, opts));
  }
  return results;
}
