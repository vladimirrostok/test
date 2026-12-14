/** Start the HTTP API server. */

import { createApiServer } from "./app.ts";

const port = Number(process.env.PORT ?? 3000);
// Local use follows MCP guidance; a container can set HOST=0.0.0.0 for port forwarding.
const host = process.env.HOST ?? "127.0.0.1";
const server = await createApiServer();

server.listen(port, host, () => {
  console.log(`HTTP API and MCP server listening on ${host}:${port}`);
});
