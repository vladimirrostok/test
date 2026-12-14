/** HTTP API for searching and viewing findings. */

import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { loadFindingsDatabase } from "./db.ts";
import { createFindingsMcpHandler } from "./mcp.ts";
import {
  getFindingByUid,
  getFindingsById,
  listCases,
  searchFindings,
} from "./queries.ts";
import type { SearchFindingsOptions } from "./queries.ts";

const DEFAULT_DATA_PATH = fileURLToPath(new URL("../data/findings.json", import.meta.url));

/** Load the data once and create an HTTP server that uses it for each request. */
export async function createApiServer(dataPath = DEFAULT_DATA_PATH): Promise<Server> {
  const db = await loadFindingsDatabase(dataPath);
  const mcpHandler = createFindingsMcpHandler(db);
  const server = createServer((request, response) => {
    void handleRequest(db, mcpHandler, request, response).catch((error: unknown) => {
      console.error(error);
      if (response.headersSent) {
        response.destroy();
        return;
      }
      sendJson(response, 500, { error: "Internal server error" });
    });
  });

  server.on("close", () => {
    void mcpHandler.close();
    db.close();
  });
  return server;
}

async function handleRequest(
  db: DatabaseSync,
  mcpHandler: ReturnType<typeof createFindingsMcpHandler>,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  let url: URL;
  try {
    url = new URL(request.url ?? "/", "http://localhost");
  } catch {
    sendJson(response, 400, { error: "Invalid request URL" });
    return;
  }

  if (url.pathname === "/mcp") {
    await mcpHandler.handleRequest(request, response);
    return;
  }

  if (request.method !== "GET") {
    sendJson(response, 405, { error: "Method not allowed" }, { Allow: "GET" });
    return;
  }

  if (url.pathname === "/api/findings") {
    const options: SearchFindingsOptions = {
      query: url.searchParams.get("q") ?? undefined,
      type: url.searchParams.get("type") ?? undefined,
      caseId: url.searchParams.get("caseId") ?? undefined,
      limit: readNumber(url.searchParams.get("limit")),
      offset: readNumber(url.searchParams.get("offset")),
    };
    sendJson(response, 200, searchFindings(db, options));
    return;
  }

  if (url.pathname === "/api/cases") {
    sendJson(response, 200, { items: listCases(db) });
    return;
  }

  // Match /api/findings/id/:id or /api/findings/uid/:uid.
  // The first capture is "id" or "uid"; the second is the identifier.
  const findingPath = /^\/api\/findings\/(id|uid)\/([^/]+)$/.exec(url.pathname);
  if (!findingPath) {
    sendJson(response, 404, { error: "Not found" });
    return;
  }

  // Turn URL-encoded characters in the identifier back into normal text.
  let key: string;
  try {
    key = decodeURIComponent(findingPath[2]);
  } catch {
    sendJson(response, 400, { error: "Invalid finding identifier" });
    return;
  }

  if (findingPath[1] === "uid") {
    // A UID identifies exactly one normalized finding.
    const finding = getFindingByUid(db, key);
    if (!finding) {
      sendJson(response, 404, { error: "Finding not found" });
      return;
    }
    sendJson(response, 200, finding);
    return;
  }

  // Source IDs can repeat, so return every finding with this ID.
  const findings = getFindingsById(db, key);
  if (findings.length === 0) {
    sendJson(response, 404, { error: "Finding not found" });
    return;
  }
  sendJson(response, 200, { items: findings });
}

function readNumber(value: string | null): number | undefined {
  if (value === null || !value.trim()) return undefined;
  const number = Number(value);
  if (!Number.isFinite(number)) return undefined;
  return number;
}

function sendJson(
  response: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
  response.end(JSON.stringify(body));
}
