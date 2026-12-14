/** Start the HTTP API server. */

import { createApiServer } from "./app.ts";

const port = Number(process.env.PORT ?? 3000);
const server = await createApiServer();

server.listen(port, "0.0.0.0", () => {
  console.log(`HTTP API listening on port ${port}`);
});
