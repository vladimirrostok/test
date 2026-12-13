import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { createFindingsDatabase, loadFindingsDatabase } from "../src/db.ts";
import { normalizeFindings } from "../src/normalize-findings.ts";

const DATA_PATH = path.resolve(import.meta.dirname, "../data/findings.json");

test("createFindingsDatabase stores findings, multi-case links, and Estonian/English FTS5 rows", () => {
  const findings = normalizeFindings([
    {
      id: "F-1",
      caseId: ["C-104", "C-122"],
      entity: "Öökull",
      type: "alias",
      sourceUrl: "https://forum.example/1",
      observedAt: "2026-10-14T23:47:14+03:00",
      notes: "Šifreeritud fail ja Žurnaal leiti õngitsuskampaanias.",
    },
    {
      id: "F-2",
      caseId: null,
      entity: "198.51.100.42",
      type: "ipv4",
      notes: "Observed beaconing every 300s.",
    },
  ]);

  const db = createFindingsDatabase(findings);
  try {
    const count = db.prepare("SELECT COUNT(*) AS total FROM findings").get() as { total: number };
    assert.equal(count.total, 2);

    const caseLinks = db
      .prepare("SELECT case_id FROM finding_cases ORDER BY case_id ASC")
      .all() as Array<{ case_id: string }>;
    assert.deepEqual(
      caseLinks.map((row) => row.case_id),
      ["C-104", "C-122"],
    );

    // Built-in unicode61 remove_diacritics 2 matches Estonian text with plain ASCII queries
    for (const query of ["ookull", "Öökull", "sifreeritud", "zurnaal", "ongitsus*", "beaconing"]) {
      const hits = db
        .prepare("SELECT uid FROM findings_fts WHERE findings_fts MATCH ?")
        .all(query);
      assert.equal(hits.length, 1, `expected FTS5 match for ${query}`);
    }
  } finally {
    db.close();
  }
});

test("loadFindingsDatabase ingests all 1032 records and 40 cases from data/findings.json", async () => {
  const db = await loadFindingsDatabase(DATA_PATH);
  try {
    const findingsCount = db
      .prepare("SELECT COUNT(*) AS total FROM findings")
      .get() as { total: number };
    assert.equal(findingsCount.total, 1032);

    const casesCount = db
      .prepare("SELECT COUNT(DISTINCT case_id) AS total FROM finding_cases")
      .get() as { total: number };
    assert.equal(casesCount.total, 40);

    // Duplicate raw IDs (e.g. F-10578) are both preserved under distinct UIDs
    const duplicates = db
      .prepare("SELECT uid, entity FROM findings WHERE id = ?")
      .all("F-10578") as Array<{ uid: string; entity: string }>;
    assert.equal(duplicates.length, 2);
    assert.notEqual(duplicates[0].uid, duplicates[1].uid);
  } finally {
    db.close();
  }
});
