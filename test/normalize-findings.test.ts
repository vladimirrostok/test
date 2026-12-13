import assert from 'node:assert/strict';
import { test } from 'node:test';
import { normalizeFindings } from '../src/normalize-findings.ts';

const record = {
  caseId: 'C-1',
  entity: '198.51.100.1',
  type: 'ip',
  sourceUrl: 'https://example.test/report',
  observedAt: '2026-10-02T12:00:00Z',
  notes: 'Observed in a report.',
};

test('duplicate source IDs are flagged while records keep unique UIDs', () => {
  const findings = normalizeFindings([
    { ...record, id: 'F-1' },
    { ...record, id: 'F-1', entity: '198.51.100.2' },
  ]);

  assert.deepEqual(findings.map((finding) => finding.id), ['F-1', 'F-1']);
  assert.notEqual(findings[0].uid, findings[1].uid);
  assert.ok(findings.every((finding) => finding.qualityFlags.includes('duplicate_id')));
});

test('a collection must be an array', () => {
  assert.throws(() => normalizeFindings(null), TypeError);
});