import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  inferEntityType,
  normalizeCaseIds,
  normalizeFinding,
  normalizeFindings,
  normalizeObservedAt,
  sanitizeSourceUrl,
} from '../src/normalize.ts';

test('inferEntityType recognizes structured artifact types', () => {
  assert.equal(inferEntityType('198.51.100.68'), 'ip');
  assert.equal(inferEntityType('2001:db8::1'), 'ip');
  assert.equal(inferEntityType('0xbfd6643a4ad2fa84d7a64f888a2212c10dce9058'), 'wallet');
  assert.equal(inferEntityType('cobalt.cobalt@drift-nimbus.test'), 'email');
  assert.equal(inferEntityType('tundra-ember.test'), 'domain');
  assert.equal(inferEntityType('https://example.test/profile'), 'url');
  assert.equal(inferEntityType('tundra_onyx32'), null);
  assert.equal(inferEntityType('Öökull'), null);
});

test('sanitizeSourceUrl accepts HTTP(S) URLs and rejects other inputs', () => {
  for (const input of ["javascript:alert(1)", 'data:text/plain,hi', 'forum.example/thread/88', 42]) {
    assert.deepEqual(sanitizeSourceUrl(input), { sourceUrl: null, error: 'invalid' });
  }

  assert.deepEqual(sanitizeSourceUrl(''), { sourceUrl: null, error: null });
  assert.deepEqual(sanitizeSourceUrl('  '), { sourceUrl: null, error: null });
  assert.deepEqual(sanitizeSourceUrl(null), { sourceUrl: null, error: null });
  assert.deepEqual(
    sanitizeSourceUrl('  https://chat.example/65984?utm_source=telegram  '),
    { sourceUrl: 'https://chat.example/65984?utm_source=telegram', error: null },
  );
});

test('normalizeObservedAt converts epochs and date strings to UTC ISO format', () => {
  assert.deepEqual(normalizeObservedAt(1790590460000), {
    observedAt: '2026-09-28T10:14:20.000Z',
    flag: null,
  });
  assert.deepEqual(normalizeObservedAt(1790590460), {
    observedAt: '2026-09-28T10:14:20.000Z',
    flag: null,
  });
  assert.deepEqual(normalizeObservedAt('2026-10-02T12:32:07+03:00'), {
    observedAt: '2026-10-02T09:32:07.000Z',
    flag: null,
  });
  assert.deepEqual(normalizeObservedAt('not-a-date'), {
    observedAt: null,
    flag: 'invalid_timestamp',
  });
});

test('normalizeCaseIds trims, uppercases, and removes duplicate IDs', () => {
  assert.deepEqual(normalizeCaseIds(' C-117 '), {
    caseIds: ['C-117'],
    flags: [],
  });
  assert.deepEqual(normalizeCaseIds(' c-117'), {
    caseIds: ['C-117'],
    flags: [],
  });
  assert.deepEqual(normalizeCaseIds(['C-104', 'C-122']), {
    caseIds: ['C-104', 'C-122'],
    flags: [],
  });
  assert.deepEqual(normalizeCaseIds(['C-104', ' C-104 ']), {
    caseIds: ['C-104'],
    flags: ['duplicate_case_id'],
  });
  assert.deepEqual(normalizeCaseIds(['C-104', 'C-104']), {
    caseIds: ['C-104'],
    flags: ['duplicate_case_id'],
  });
  assert.deepEqual(normalizeCaseIds(null), {
    caseIds: [],
    flags: [],
  });
});

test('normalizeFinding normalizes one record', () => {
  const finding = normalizeFinding({
    id: 'F-1',
    caseId: 'C-117',
    entity: '198.51.100.68',
    type: 'ip',
    sourceUrl: 'https://example.test/report',
    observedAt: '2026-10-02T12:32:07Z',
    notes: 'Analyst checked this record.',
  });

  assert.match(finding.uid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  assert.equal(finding.id, 'F-1');
  assert.deepEqual(finding.caseIds, ['C-117']);
  assert.equal(finding.entity, '198.51.100.68');
  assert.equal(finding.type, 'ip');
  assert.equal(finding.inferredType, null);
  assert.equal(finding.observedAt, '2026-10-02T12:32:07.000Z');
  assert.deepEqual(finding.qualityFlags, []);
});

test('malformed URL strings become null and receive one quality flag', () => {
  const finding = normalizeFinding({
    id: 'F-1',
    caseId: 'C-1',
    entity: '198.51.100.68',
    type: 'ip',
    sourceUrl: 'javascript:alert(1)',
    observedAt: '2026-10-02T12:00:00Z',
    notes: 'Observed.',
  });

  assert.equal(finding.sourceUrl, null);
  assert.deepEqual(finding.qualityFlags, ['invalid_source_url']);
});

test('empty source URLs stay null without an invalid URL flag', () => {
  const finding = normalizeFinding({
    id: 'F-1',
    caseId: 'C-1',
    entity: '198.51.100.68',
    type: 'ip',
    sourceUrl: '',
    observedAt: '2026-10-02T12:00:00Z',
    notes: 'Observed.',
  });

  assert.equal(finding.sourceUrl, null);
  assert.ok(!finding.qualityFlags.includes('invalid_source_url'));
});

test('trimming values does not add normalization flags', () => {
  const finding = normalizeFinding({
    id: 'F-1',
    caseId: ' C-1 ',
    entity: ' 198.51.100.68 ',
    type: ' ip ',
    sourceUrl: 'https://example.test/report',
    observedAt: '2026-10-02T12:00:00Z',
    notes: 'Observed.',
  });

  assert.deepEqual(finding.caseIds, ['C-1']);
  assert.equal(finding.entity, '198.51.100.68');
  assert.equal(finding.type, 'ip');
  assert.deepEqual(finding.qualityFlags, []);
});

test('normalizeFinding cleans every input field in one record', () => {
  const raw = {
    id: ' F-1 ',
    caseId: [' c-1 ', 'C-2', 'C-2'],
    entity: ' 198.51.100.68 ',
    type: ' Domain ',
    sourceUrl: '  https://example.test/report?utm_source=chat  ',
    observedAt: 1790590460,
    notes: null,
  };
  const finding = normalizeFinding(raw);

  assert.equal(finding.id, 'F-1');
  assert.match(finding.uid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  assert.deepEqual(finding.caseIds, ['C-1', 'C-2']);
  assert.equal(finding.entity, '198.51.100.68');
  assert.equal(finding.type, 'domain');
  assert.equal(finding.inferredType, 'ip');
  assert.equal(finding.sourceUrl, 'https://example.test/report?utm_source=chat');
  assert.equal(finding.observedAt, '2026-09-28T10:14:20.000Z');
  assert.equal(finding.notes, '');
  assert.deepEqual(new Set(finding.qualityFlags), new Set([
    'type_entity_mismatch',
    'duplicate_case_id',
  ]));
});

test('IPv6 is accepted as an IP type', () => {
  const finding = normalizeFinding({
    id: 'F-2',
    caseId: 'C-1',
    entity: '2001:db8::1',
    type: 'ipv6',
    sourceUrl: 'https://example.test/report',
    observedAt: '2026-10-02T12:00:00Z',
    notes: 'Observed.',
  });

  assert.equal(finding.type, 'ip');
  assert.equal(finding.inferredType, null);
  assert.deepEqual(finding.qualityFlags, []);
});

test('entity must be a non-empty string', () => {
  const base = {
    id: 'F-3',
    caseId: 'C-1',
    type: 'ip',
    sourceUrl: 'https://example.test/report',
    observedAt: '2026-10-02T12:00:00Z',
    notes: 'Observed.',
  };

  for (const entity of [undefined, null, 42, '', '  ']) {
    assert.throws(() => normalizeFinding({ ...base, entity }));
  }
  assert.throws(() => normalizeFinding(base));
});

test('fields reject values with the wrong type', () => {
  const record = {
    id: 'F-1',
    caseId: 'C-1',
    entity: '198.51.100.68',
    type: 'ip',
    sourceUrl: 'https://example.test/report',
    observedAt: '2026-10-02T12:00:00Z',
    notes: 'Observed.',
  };

  const invalidRecords = [
    { ...record, id: 1 },
    { ...record, type: 'creature' },
    { ...record, caseId: [1, 2] },
    { ...record, sourceUrl: 42 },
    { ...record, observedAt: true },
    { ...record, notes: 42 },
  ];

  for (const invalidRecord of invalidRecords) {
    assert.throws(() => normalizeFinding(invalidRecord));
  }
});

test('duplicate source IDs are flagged while records keep unique UIDs', () => {
  const base = {
    caseId: 'C-1',
    entity: '198.51.100.1',
    type: 'ip',
    sourceUrl: 'https://example.test/report',
    observedAt: '2026-10-02T12:00:00Z',
    notes: 'Observed in a report.',
  };
  const findings = normalizeFindings([
    { ...base, id: 'F-1' },
    { ...base, id: 'F-1', entity: '198.51.100.2' },
  ]);

  assert.deepEqual(findings.map((finding) => finding.id), ['F-1', 'F-1']);
  assert.notEqual(findings[0].uid, findings[1].uid);
  assert.ok(findings.every((finding) => finding.qualityFlags.includes('duplicate_id')));
});

test('a collection must be an array', () => {
  assert.throws(() => normalizeFindings(null), TypeError);
});
