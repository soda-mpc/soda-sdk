#!/usr/bin/env node
// Entrypoint for the soda-mcp binary. Compiles to dist/index.js (see package.json "bin").
import { main } from "./src/server.js";

main().catch((err: unknown) => {
  console.error("soda-mcp failed to start:", err instanceof Error ? err.message : err);
  process.exit(1);
});
