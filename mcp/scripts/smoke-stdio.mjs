#!/usr/bin/env node
// End-to-end smoke test: spawns the built server over stdio, lists tools, calls every tool.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const entry = path.resolve(here, "..", "dist", "index.js");

const EXPECTED_TOOLS = [
  "search_docs",
  "list_supported_chains",
  "get_contract_addresses",
  "list_confidential_tokens",
  "how_to_wrap",
  "how_to_transfer",
];

const CALLS = [
  { name: "search_docs", arguments: { query: "ERC-7984 wrap", limit: 3 } },
  { name: "list_supported_chains", arguments: {} },
  { name: "list_supported_chains", arguments: { include_testnets: false } },
  { name: "get_contract_addresses", arguments: { chain: "arbitrum" } },
  { name: "get_contract_addresses", arguments: {} },
  { name: "get_contract_addresses", arguments: { chain: "base" }, expectError: true },
  { name: "list_confidential_tokens", arguments: {} },
  { name: "list_confidential_tokens", arguments: { chain: "sepolia" } },
  { name: "how_to_wrap", arguments: { method: "all", chain: "eth" } },
  { name: "how_to_transfer", arguments: { language: "all" } },
];

const failures = [];
const transport = new StdioClientTransport({ command: process.execPath, args: [entry], stderr: "pipe" });
const client = new Client({ name: "soda-mcp-smoke", version: "0.1.0" });

try {
  await client.connect(transport);
  const info = client.getServerVersion();
  console.log(`Connected to ${info?.name} ${info?.version}`);

  const { tools } = await client.listTools();
  const byName = new Map(tools.map((t) => [t.name, t]));
  for (const name of EXPECTED_TOOLS) {
    const t = byName.get(name);
    if (!t) failures.push(`missing tool ${name}`);
    else if (t.annotations?.readOnlyHint !== true) failures.push(`${name}: readOnlyHint is not true`);
    else if (t.annotations?.destructiveHint !== false) failures.push(`${name}: destructiveHint is not false`);
    else if (t.annotations?.openWorldHint !== false) failures.push(`${name}: openWorldHint is not false`);
  }
  if (tools.length !== EXPECTED_TOOLS.length) failures.push(`expected ${EXPECTED_TOOLS.length} tools, got ${tools.length}`);
  console.log(`listTools: ${tools.length} tools, all readOnlyHint=true: ${tools.every((t) => t.annotations?.readOnlyHint === true)}`);

  const called = new Set();
  for (const call of CALLS) {
    const label = `${call.name}(${JSON.stringify(call.arguments)})`;
    try {
      const res = await client.callTool({ name: call.name, arguments: call.arguments });
      const text = (res.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\n");
      const isError = res.isError === true;
      if (isError !== Boolean(call.expectError)) {
        failures.push(`${label}: isError=${isError}, expected ${Boolean(call.expectError)}: ${text.slice(0, 200)}`);
        console.log(`  FAIL ${label}`);
        continue;
      }
      if (!text) {
        failures.push(`${label}: empty output`);
        continue;
      }
      called.add(call.name);
      console.log(`  PASS ${label.padEnd(72)} ${String(text.length).padStart(6)} chars${isError ? " (expected error)" : ""}`);
    } catch (err) {
      failures.push(`${label}: ${err instanceof Error ? err.message : String(err)}`);
      console.log(`  FAIL ${label}`);
    }
  }
  for (const name of EXPECTED_TOOLS) if (!called.has(name)) failures.push(`tool ${name} was not exercised successfully`);
} catch (err) {
  failures.push(`connection: ${err instanceof Error ? err.message : String(err)}`);
} finally {
  await client.close().catch(() => {});
}

if (failures.length) {
  console.error(`\nSmoke test FAILED (${failures.length}):\n - ${failures.join("\n - ")}`);
  process.exit(1);
}
console.log(`\nSmoke test passed: ${EXPECTED_TOOLS.length} tools listed, ${CALLS.length} calls OK.`);
