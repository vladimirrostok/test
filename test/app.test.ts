import assert from "node:assert/strict";
import type { Server } from "node:http";
import path from "node:path";
import { after, before, test } from "node:test";
import { startApiServer } from "../src/app.ts";
import type { NormalizedFinding } from "../src/types.ts";

const DATA_PATH = path.resolve(import.meta.dirname, "../data/findings.json");
const MCP_META = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": { name: "findings-api-test", version: "1.0.0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};
let server: Server;
let apiUrl: string;

before(async () => {
  server = await startApiServer(0, "127.0.0.1", DATA_PATH);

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

test("HTTP API applies quality and timestamp sort before paginating", async () => {
  const search = `${apiUrl}/api/findings?quality=duplicate_id&limit=1`;
  const responses = await Promise.all([
    fetch(`${search}&sort=oldest`),
    fetch(`${search}&sort=oldest&offset=1`),
    fetch(`${search}&sort=newest`),
  ]);
  const findings: NormalizedFinding[] = [];
  for (const response of responses) {
    assert.equal(response.status, 200);
    const page = await response.json() as { total: number; items: NormalizedFinding[] };
    assert.equal(page.total, 4);
    assert.equal(page.items.length, 1);
    assert.ok(page.items[0].qualityFlags.includes("duplicate_id"));
    findings.push(page.items[0]);
  }

  const [first, second, last] = findings;
  assert.ok(first.observedAt && second.observedAt && last.observedAt);
  assert.ok(first.observedAt < second.observedAt);
  assert.ok(second.observedAt < last.observedAt);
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

test("MCP endpoint lists and calls the required tools using the 2026-07-28 protocol", async () => {
  const listResponse = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: mcpHeaders("tools/list"),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
      params: { _meta: MCP_META },
    }),
  });
  const listResult = await listResponse.json() as {
    result: {
      tools: Array<{
        name: string;
        title?: string;
        description?: string;
        annotations?: {
          readOnlyHint?: boolean;
          destructiveHint?: boolean;
        };
        inputSchema?: JsonSchema;
        outputSchema?: JsonSchema;
      }>;
    };
  };

  assert.equal(listResponse.status, 200);
  assert.equal(listResponse.headers.get("mcp-session-id"), null);
  assert.deepEqual(
    listResult.result.tools.map((tool) => tool.name),
    ["search_findings", "get_finding", "list_cases"],
  );

  for (const tool of listResult.result.tools) {
    assert.ok(tool.title?.trim(), `${tool.name} should have a title`);
    assert.ok(tool.description?.trim(), `${tool.name} should have a description`);
    assert.equal(tool.annotations?.readOnlyHint, true, `${tool.name} should be marked read-only`);
    assert.equal(tool.annotations?.destructiveHint, false, `${tool.name} should be marked non-destructive`);
    assert.ok(tool.inputSchema?.description, `${tool.name} should describe its input schema`);
    assert.ok(schemaFieldsHaveDescriptions(tool.inputSchema), `${tool.name} input fields should be described`);
    assert.ok(tool.outputSchema?.description, `${tool.name} should describe its output schema`);
    assert.ok(schemaFieldsHaveDescriptions(tool.outputSchema), `${tool.name} output fields should be described`);
  }

  const search = await callMcpTool("search_findings", { query: "ookull" });
  assert.ok(search.items.some((finding) => finding.entity === "Öökull"));

  const filteredOnly = await callMcpTool("search_findings", { type: "wallet", caseId: "C-104" });
  assert.ok(filteredOnly.items.length >= 1);
  assert.ok(filteredOnly.items.every((f) => f.type === "wallet" && f.caseIds.includes("C-104")));

  const finding = await callMcpTool("get_finding", { id: "F-10578" });
  assert.equal(finding.items.length, 2);

  const cases = await callMcpTool("list_cases", {});
  assert.equal(cases.items.length, 40);
});

test("MCP enforces origin, protocol headers, and POST-only transport requirements", async () => {
  const originResponse = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: { ...mcpHeaders("tools/list"), Origin: "https://untrusted.example" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
      params: { _meta: MCP_META },
    }),
  });
  assert.equal(originResponse.status, 403);

  const versionResponse = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: { ...mcpHeaders("tools/list"), "MCP-Protocol-Version": "2025-11-25" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
      params: { _meta: MCP_META },
    }),
  });
  assert.equal(versionResponse.status, 400);
  const versionError = await versionResponse.json() as { error?: { code?: number } };
  assert.equal(versionError.error?.code, -32020);

  const mismatchedMethodResponse = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: mcpHeaders("tools/list"),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "search_findings", arguments: { query: "test" }, _meta: MCP_META },
    }),
  });
  assert.equal(mismatchedMethodResponse.status, 400);
  const methodError = await mismatchedMethodResponse.json() as { error?: { code?: number } };
  assert.equal(methodError.error?.code, -32020);

  const missingVersionHeaders = mcpHeaders("tools/list");
  delete missingVersionHeaders["MCP-Protocol-Version"];
  const missingVersionResponse = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: missingVersionHeaders,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
      params: { _meta: MCP_META },
    }),
  });
  assert.equal(missingVersionResponse.status, 400);
  const missingVersionError = await missingVersionResponse.json() as { error?: { code?: number } };
  assert.equal(missingVersionError.error?.code, -32020);

  const missingNameResponse = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: mcpHeaders("tools/call"),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "list_cases", arguments: {}, _meta: MCP_META },
    }),
  });
  assert.equal(missingNameResponse.status, 400);
  const nameError = await missingNameResponse.json() as { error?: { code?: number } };
  assert.equal(nameError.error?.code, -32020);

  const mismatchedNameResponse = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: mcpHeaders("tools/call", "search_findings"),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "list_cases", arguments: {}, _meta: MCP_META },
    }),
  });
  assert.equal(mismatchedNameResponse.status, 400);
  const mismatchedNameError = await mismatchedNameResponse.json() as { error?: { code?: number } };
  assert.equal(mismatchedNameError.error?.code, -32020);

  const getResponse = await fetch(`${apiUrl}/mcp`, {
    headers: { Accept: "application/json, text/event-stream" },
  });
  assert.equal(getResponse.status, 405);
  assert.equal(getResponse.headers.get("allow"), "POST");

  const deleteResponse = await fetch(`${apiUrl}/mcp`, { method: "DELETE" });
  assert.equal(deleteResponse.status, 405);
  assert.equal(deleteResponse.headers.get("allow"), "POST");
});

test("Web UI serves index.html, styles.css, and app.js with CSP headers", async () => {
  const indexResponse = await fetch(`${apiUrl}/`);
  assert.equal(indexResponse.status, 200);
  assert.match(indexResponse.headers.get("content-type") ?? "", /text\/html/);
  assert.match(indexResponse.headers.get("content-security-policy") ?? "", /default-src 'self'/);
  const html = await indexResponse.text();
  assert.match(html, /Cyber Findings Explorer/);

  const indexFile = await fetch(`${apiUrl}/index.html`);
  assert.equal(indexFile.status, 200);
  assert.equal(await indexFile.text(), html);

  const manifest = await fetch(`${apiUrl}/package.json`);
  assert.equal(manifest.status, 404);
  await manifest.text();

  const cssResponse = await fetch(`${apiUrl}/styles.css`);
  assert.equal(cssResponse.status, 200);
  assert.match(cssResponse.headers.get("content-type") ?? "", /text\/css/);
  await cssResponse.arrayBuffer();

  const jsResponse = await fetch(`${apiUrl}/app.js`);
  assert.equal(jsResponse.status, 200);
  assert.match(jsResponse.headers.get("content-type") ?? "", /text\/javascript/);
  await jsResponse.arrayBuffer();

  const summaryResponse = await fetch(`${apiUrl}/api/summary`);
  assert.equal(summaryResponse.status, 200);
  const summary = await summaryResponse.json() as {
    totalFindings: number;
    flaggedFindings: number;
    typeCounts: Record<string, number>;
  };
  assert.equal(summary.totalFindings, 1032);
  assert.equal(summary.flaggedFindings, 11);
  assert.equal(summary.typeCounts.wallet, 184);

  const flaggedResponse = await fetch(`${apiUrl}/api/findings?quality=any`);
  assert.equal(flaggedResponse.status, 200);
  const flagged = await flaggedResponse.json() as { total: number };
  assert.equal(flagged.total, 11);

  const owlSearch = await fetch(`${apiUrl}/api/findings?q=ookull&limit=1`);
  const owlData = await owlSearch.json() as { items: NormalizedFinding[] };
  const relatedResponse = await fetch(`${apiUrl}/api/findings/related/${owlData.items[0].uid}`);
  assert.equal(relatedResponse.status, 200);
  const related = await relatedResponse.json() as { items: NormalizedFinding[] };
  assert.ok(related.items.length >= 1);
});

function mcpHeaders(method: string, toolName?: string): Record<string, string> {
  return {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "MCP-Protocol-Version": "2026-07-28",
    "Mcp-Method": method,
    ...(toolName ? { "Mcp-Name": toolName } : {}),
  };
}

interface JsonSchema {
  description?: string;
  type?: string;
  properties?: Record<string, JsonSchema>;
  items?: JsonSchema;
}

function schemaFieldsHaveDescriptions(schema: JsonSchema): boolean {
  for (const [name, field] of Object.entries(schema.properties ?? {})) {
    if (!name || !field.description?.trim() || !schemaFieldsHaveDescriptions(field)) return false;
  }
  return !schema.items || (
    Boolean(schema.items.description?.trim()) && schemaFieldsHaveDescriptions(schema.items)
  );
}

async function callMcpTool(name: string, arguments_: Record<string, unknown>) {
  const response = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: mcpHeaders("tools/call", name),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name, arguments: arguments_, _meta: MCP_META },
    }),
  });
  const result = await response.json() as {
    result: {
      content: Array<{ text: string }>;
      structuredContent?: { items: Array<NormalizedFinding> };
    };
  };

  assert.equal(response.status, 200);
  assert.ok(result.result.structuredContent);
  return JSON.parse(result.result.content[0].text) as { items: Array<NormalizedFinding> };
}
