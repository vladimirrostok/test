/** Serve the web app, HTTP API, and MCP on one Express server. */

import express, { type ErrorRequestHandler } from "express";
import type { Server } from "node:http";
import { fileURLToPath } from "node:url";
import { loadFindingsDatabase } from "./db.ts";
import { createFindingsMcpHandler } from "./mcp.ts";
import {
  getDatasetSummary,
  getFindingByUid,
  getFindingsById,
  getRelatedFindingsByEntity,
  listCases,
  searchFindings,
} from "./queries.ts";

const DEFAULT_DATA_PATH = fileURLToPath(new URL("../data/findings.json", import.meta.url));
const PUBLIC_PATH = fileURLToPath(new URL("../public/", import.meta.url));

export async function startApiServer(
  port: number,
  host: string,
  dataPath = DEFAULT_DATA_PATH,
): Promise<Server> {
  const db = await loadFindingsDatabase(dataPath);
  const mcp = createFindingsMcpHandler(db);
  const app = express();
  app.disable("x-powered-by");
  app.enable("case sensitive routing");
  app.enable("strict routing");

  // Give the SDK the original request stream so it can enforce the MCP protocol.
  app.all("/mcp", mcp.handleRequest);

  app.use((request, response, next) => {
    if (request.method !== "GET") {
      response.set("Allow", "GET").status(405).json({ error: "Method not allowed" });
      return;
    }
    next();
  });

  app.get("/api/findings", (request, response) => {
    const { q, type, caseId, quality, sort, limit, offset } = request.query;
    response.json(searchFindings(db, {
      query: queryValue(q),
      type: queryValue(type),
      caseId: queryValue(caseId),
      quality: queryValue(quality),
      sort: queryValue(sort) === "oldest" ? "oldest" : "newest",
      limit: readNumber(queryValue(limit)),
      offset: readNumber(queryValue(offset)),
    }));
  });

  app.get("/api/summary", (_request, response) => {
    response.json(getDatasetSummary(db));
  });

  app.get("/api/cases", (_request, response) => {
    response.json({ items: listCases(db) });
  });

  app.get("/api/findings/related/:uid", (request, response) => {
    response.json({ items: getRelatedFindingsByEntity(db, request.params.uid) });
  });

  app.get("/api/findings/uid/:uid", (request, response) => {
    const finding = getFindingByUid(db, request.params.uid);
    if (!finding) {
      response.status(404).json({ error: "Finding not found" });
      return;
    }
    response.json(finding);
  });

  // One source ID can match several records.
  app.get("/api/findings/id/:id", (request, response) => {
    const items = getFindingsById(db, request.params.id);
    if (items.length === 0) {
      response.status(404).json({ error: "Finding not found" });
      return;
    }
    response.json({ items });
  });

  app.use(express.static(PUBLIC_PATH, {
    redirect: false,
    setHeaders(response) {
      response.setHeader("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'");
      response.setHeader("X-Content-Type-Options", "nosniff");
    },
  }));

  app.use((_request, response) => {
    response.status(404).json({ error: "Not found" });
  });
  app.use(handleError);

  function closeResources() {
    void mcp.close().catch(console.error);
    db.close();
  }

  return new Promise<Server>((resolve, reject) => {
    const server = app.listen(port, host, (error?: Error) => {
      if (error) {
        closeResources();
        reject(error);
        return;
      }
      server.once("close", closeResources);
      resolve(server);
    });
  });
}

// Keep the first value if a query parameter appears more than once.
function queryValue(value: unknown): string | undefined {
  if (Array.isArray(value)) value = value[0];
  if (typeof value === "string") return value;
}

function readNumber(value: string | undefined): number | undefined {
  if (!value?.trim()) return undefined;
  const number = Number(value);
  if (!Number.isFinite(number)) return undefined;
  return number;
}

const handleError: ErrorRequestHandler = (error: unknown, _request, response, next) => {
  if (response.headersSent) {
    next(error);
    return;
  }
  if (error instanceof URIError) {
    response.status(400).json({ error: "Invalid finding identifier" });
    return;
  }
  console.error(error);
  response.status(500).json({ error: "Internal server error" });
};
