import assert from "node:assert/strict";
import type { Server } from "node:http";
import path from "node:path";
import { after, before, test } from "node:test";
import { createApiServer } from "../src/app.ts";
import type { NormalizedFinding } from "../src/types.ts";

const DATA_PATH = path.resolve(import.meta.dirname, "../data/findings.json");
let server: Server;
let apiUrl: string;

before(async () => {
  server = await createApiServer(DATA_PATH);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));

  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected a TCP address");
  apiUrl = `http://127.0.0.1:${address.port}`;
});

after(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });
});

test("HTTP API searches findings and returns filters and pagination", async () => {
  const response = await fetch(`${apiUrl}/api/findings?q=ookull&limit=1`);
  const result = await response.json() as {
    total: number;
    limit: number;
    items: NormalizedFinding[];
  };

  assert.equal(response.status, 200);
  assert.ok(result.total > 0);
  assert.equal(result.limit, 1);
  assert.equal(result.items[0].entity, "Öökull");
});

test("HTTP API keeps source ID and UID lookups separate", async () => {
  const idResponse = await fetch(`${apiUrl}/api/findings/id/F-10578`);
  const idResult = await idResponse.json() as { items: NormalizedFinding[] };

  assert.equal(idResponse.status, 200);
  assert.equal(idResult.items.length, 2);

  const uid = idResult.items[0].uid;
  const uidResponse = await fetch(`${apiUrl}/api/findings/uid/${uid}`);
  const uidResult = await uidResponse.json() as NormalizedFinding;

  assert.equal(uidResponse.status, 200);
  assert.equal(uidResult.uid, uid);
});

test("HTTP API lists cases and returns clear errors for unsupported requests", async () => {
  const casesResponse = await fetch(`${apiUrl}/api/cases`);
  const casesResult = await casesResponse.json() as {
    items: Array<{ caseId: string; findingCount: number }>;
  };

  assert.equal(casesResponse.status, 200);
  assert.equal(casesResult.items.length, 40);
  assert.equal(casesResult.items[0].caseId, "C-101");
  assert.equal(casesResult.items.at(-1)?.caseId, "C-140");

  const missingResponse = await fetch(`${apiUrl}/api/findings/id/NOT-FOUND`);
  assert.equal(missingResponse.status, 404);

  const methodResponse = await fetch(`${apiUrl}/api/findings`, { method: "POST" });
  assert.equal(methodResponse.status, 405);
  assert.equal(methodResponse.headers.get("allow"), "GET");
});
