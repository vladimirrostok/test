import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { loadFindingsDatabase } from "../src/db.ts";
import {
  buildFtsQuery,
  getDatasetSummary,
  getFindingByUid,
  getFindingsById,
  getRelatedFindingsByEntity,
  listCases,
  searchFindings,
} from "../src/queries.ts";

const DATA_PATH = path.resolve(import.meta.dirname, "../data/findings.json");

test("buildFtsQuery turns words into quoted prefix terms", () => {
  assert.equal(
    buildFtsQuery("drift-nimbus.test"),
    '"drift"* AND "nimbus"* AND "test"*',
  );
  assert.equal(buildFtsQuery('OR "x"'), '"OR"* AND "x"*');
  assert.equal(buildFtsQuery("..."), null);
});

test("searchFindings searches Estonian and English text and applies filters", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    // Estonian search without diacritics matches "Öökull"
    const ookull = searchFindings(db, { query: "ookull" });
    assert.ok(ookull.total > 0);
    assert.equal(ookull.items[0].entity, "Öökull");

    // Prefix search in Estonian notes ("ongitsus" -> "õngitsuskampaanias")
    const phishingEstonian = searchFindings(db, { query: "ongitsus" });
    assert.ok(phishingEstonian.total > 0);

    const phishingEnglish = searchFindings(db, { query: "phishing" });
    assert.ok(phishingEnglish.total > 0);

    // Structured indicators and punctuation don't throw FTS5 syntax errors
    assert.ok(searchFindings(db, { query: "198.51.100" }).total > 0);
    assert.ok(searchFindings(db, { query: "drift-nimbus.test" }).total > 0);
    assert.ok(searchFindings(db, { query: "<script>" }).total > 0);
    assert.equal(searchFindings(db, { query: "..." }).total, 0);

    const allIps = searchFindings(db, { type: "ip" });
    const emptyPage = searchFindings(db, { type: "ip", limit: 1, offset: 10_000 });
    assert.equal(emptyPage.total, allIps.total);
    assert.deepEqual(emptyPage.items, []);

    // Combined type + caseId filter
    const filtered = searchFindings(db, { type: "wallet", caseId: "C-104" });
    assert.ok(filtered.total >= 1);
    for (const item of filtered.items) {
      assert.equal(item.type, "wallet");
      assert.ok(item.caseIds.includes("C-104"));
    }
  } finally {
    db.close();
  }
});

test("source ID and UID lookups are separate and handle repeated source IDs", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    // F-10578 appears twice in findings.json for two distinct records
    const bySourceId = getFindingsById(db, "F-10578");
    assert.equal(bySourceId.length, 2);
    assert.notEqual(bySourceId[0].uid, bySourceId[1].uid);

    // UID lookup returns only the exact finding, not the other record with its source ID.
    const byUid = getFindingByUid(db, bySourceId[1].uid);
    assert.ok(byUid);
    assert.equal(byUid.uid, bySourceId[1].uid);

    // A value is checked only in the field requested by the function.
    assert.equal(getFindingByUid(db, "F-10578"), null);
    assert.deepEqual(getFindingsById(db, bySourceId[0].uid), []);

    // Unassigned record (F-10767) reconstructs caseIds as empty array []
    const unassigned = getFindingsById(db, "F-10767");
    assert.equal(unassigned.length, 1);
    assert.deepEqual(unassigned[0].caseIds, []);

    assert.deepEqual(getFindingsById(db, "F-DOES-NOT-EXIST"), []);
    assert.equal(getFindingByUid(db, "F-DOES-NOT-EXIST"), null);
  } finally {
    db.close();
  }
});

test("listCases returns all 40 cases with finding counts", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    const cases = listCases(db);
    // This dataset contains 40 distinct cases, sorted by case ID.
    assert.equal(cases.length, 40);
    assert.equal(cases[0].caseId, "C-101");
    // at(-1) returns the last item in the array.
    assert.equal(cases.at(-1)?.caseId, "C-140");
    // Every listed case is linked to at least one finding.
    assert.ok(cases.every((c) => c.findingCount > 0));
  } finally {
    db.close();
  }
});

test("searchFindings filters by quality flag", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    // The dataset has 11 flagged findings: 4 duplicate IDs, 4 type mismatches, 3 invalid URLs.
    assert.equal(searchFindings(db, { quality: "any" }).total, 11);
    assert.equal(searchFindings(db, { quality: "duplicate_id" }).total, 4);
    assert.equal(searchFindings(db, { quality: "type_entity_mismatch" }).total, 4);
    assert.equal(searchFindings(db, { quality: "invalid_source_url" }).total, 3);
    assert.equal(searchFindings(db, { quality: "no_such_flag" }).total, 0);

    const flagged = searchFindings(db, { quality: "duplicate_id" });
    assert.ok(flagged.items.every((item) => item.qualityFlags.includes("duplicate_id")));

    // Quality combines with a text query.
    const combined = searchFindings(db, { query: "sable-nimbus", quality: "duplicate_id" });
    assert.ok(combined.total >= 1);
  } finally {
    db.close();
  }
});

test("searchFindings sorts by observation time", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    const newest = searchFindings(db, { sort: "newest", limit: 50 }).items;
    const oldest = searchFindings(db, { sort: "oldest", limit: 50 }).items;
    const times = (items: typeof newest) => items.map((item) => item.observedAt ?? "");

    // ISO timestamps sort correctly as plain strings.
    assert.deepEqual(times(newest), [...times(newest)].sort().reverse());
    assert.deepEqual(times(oldest), [...times(oldest)].sort());
    assert.ok(times(newest)[0] >= times(oldest)[0]);
  } finally {
    db.close();
  }
});

test("getDatasetSummary counts findings, flagged records, and types", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    const summary = getDatasetSummary(db);
    assert.equal(summary.totalFindings, 1032);
    assert.equal(summary.flaggedFindings, 11);
    assert.equal(summary.typeCounts.wallet, 184);
    // Type counts add up to the total.
    const typeTotal = Object.values(summary.typeCounts).reduce((sum, count) => sum + count, 0);
    assert.equal(typeTotal, 1032);
  } finally {
    db.close();
  }
});

test("getRelatedFindingsByEntity returns other sightings of the same entity", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    const owl = searchFindings(db, { query: "ookull", limit: 1 }).items[0];
    const related = getRelatedFindingsByEntity(db, owl.uid);

    assert.ok(related.length >= 1 && related.length <= 12);
    assert.ok(related.every((item) => item.uid !== owl.uid));
    assert.ok(related.every((item) => item.entity.toLowerCase() === owl.entity.toLowerCase()));

    assert.deepEqual(getRelatedFindingsByEntity(db, "NOT-A-UID"), []);
    assert.deepEqual(getRelatedFindingsByEntity(db, "  "), []);
  } finally {
    db.close();
  }
});

test("prepared statements safely handle SQL and FTS5 injection payloads", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    const sqlPayload = "'; DROP TABLE findings; --";

    assert.equal(getFindingByUid(db, sqlPayload), null);
    assert.deepEqual(getFindingsById(db, sqlPayload), []);
    assert.equal(searchFindings(db, { type: sqlPayload }).total, 0);
    assert.equal(searchFindings(db, { caseId: sqlPayload }).total, 0);
    assert.equal(searchFindings(db, { quality: sqlPayload }).total, 0);
    assert.equal(searchFindings(db, { query: sqlPayload }).total, 0);
    assert.equal(searchFindings(db, { query: 'NEAR(a b) OR NOT * "unterminated' }).total, 0);

    // Table remains completely intact after all injection attempts
    assert.equal(searchFindings(db).total, 1032);
  } finally {
    db.close();
  }
});
