import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { loadFindingsDatabase } from "../src/db.ts";
import {
  buildFtsQuery,
  getFindingByUid,
  getFindingsById,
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

test("prepared statements safely handle SQL and FTS5 injection payloads", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    const sqlPayload = "'; DROP TABLE findings; --";

    assert.equal(getFindingByUid(db, sqlPayload), null);
    assert.deepEqual(getFindingsById(db, sqlPayload), []);
    assert.equal(searchFindings(db, { type: sqlPayload }).total, 0);
    assert.equal(searchFindings(db, { caseId: sqlPayload }).total, 0);
    assert.equal(searchFindings(db, { query: sqlPayload }).total, 0);
    assert.equal(searchFindings(db, { query: 'NEAR(a b) OR NOT * "unterminated' }).total, 0);

    // Table remains completely intact after all injection attempts
    assert.equal(searchFindings(db).total, 1032);
  } finally {
    db.close();
  }
});
