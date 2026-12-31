// Checks every piece of authored text (tool metadata, tool outputs, README, server.json)
// against the fact and style rules for this server.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  TOOL_DEFINITIONS,
  getContractAddressesTool,
  howToTransferTool,
  howToWrapTool,
  listConfidentialTokensTool,
  listSupportedChainsTool,
  searchDocsTool,
} from "../src/tools.js";
import { FACTS } from "../src/facts.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(here, "..", ".."); // dist/test -> mcp/
const readme = readFileSync(path.join(pkgRoot, "README.md"), "utf8");
const serverJson = readFileSync(path.join(pkgRoot, "server.json"), "utf8");

function toolMetadataText(): string {
  const parts: string[] = [];
  for (const [name, def] of Object.entries(TOOL_DEFINITIONS)) {
    parts.push(name, def.title, def.description);
    for (const schema of Object.values(def.inputSchema)) {
      const desc = (schema as { description?: string }).description;
      if (desc) parts.push(desc);
    }
  }
  return parts.join("\n");
}

const outputs: Record<string, string> = {
  "tool metadata": toolMetadataText(),
  "list_supported_chains": listSupportedChainsTool({ include_testnets: true }).text,
  "get_contract_addresses": getContractAddressesTool({}).text,
  "get_contract_addresses unknown": getContractAddressesTool({ chain: "unknown" }).text,
  "list_confidential_tokens": listConfidentialTokensTool({ include_testnets: true }).text,
  "how_to_wrap all": howToWrapTool({ method: "all", chain: "celo" }).text,
  "how_to_wrap approve_and_wrap": howToWrapTool({ method: "approve_and_wrap" }).text,
  "how_to_wrap wrap_with_permit": howToWrapTool({ method: "wrap_with_permit" }).text,
  "how_to_wrap unwrap": howToWrapTool({ method: "unwrap" }).text,
  "how_to_transfer all": howToTransferTool({ language: "all" }).text,
  "how_to_transfer typescript": howToTransferTool({ language: "typescript" }).text,
  "how_to_transfer python": howToTransferTool({ language: "python" }).text,
  "how_to_transfer solidity": howToTransferTool({ language: "solidity" }).text,
  "search_docs no-result text": searchDocsTool({ query: "zzzzqqqq" }).text,
  "facts": Object.values(FACTS).join("\n"),
  "README.md": readme,
  "server.json": serverJson,
};

const FORBIDDEN: Array<[string, RegExp]> = [
  ["em/en dash", /[\u2013\u2014]/],
  ["observer extension", /observer/i],
  ["reusable FHE claim", /reusable\s+(FHE|ciphertext)/i],
  ["ZK proof claim", /\bZK\b|zk-?proof|zero[- ]knowledge/i],
  ["FIPS wording", /FIPS/i],
  ["superlative", /\b(best|fastest|leading|unmatched|world-class|revolutionary|ultimate|most)\b/i],
  ["patent", /patent/i],
  ["speed figure", /\b\d+(\.\d+)?\s?(ms|milliseconds?|seconds?|tps|x\s+faster)\b/i],
  ["throughput or speed claim", /throughput|transactions per second|\bfaster\b|\bcheaper\b/i],
  ["cost figure", /\$\s?\d|\b\d+(\.\d+)?\s?(usd|gwei|cents?)\b/i],
  ["percentage figure", /\b\d+(\.\d+)?\s?%/],
];

describe("authored text compliance", () => {
  for (const [label, text] of Object.entries(outputs)) {
    test(`${label}: no forbidden wording`, () => {
      assert.ok(text.length > 0);
      for (const [rule, re] of FORBIDDEN) {
        const m = re.exec(text);
        assert.equal(m, null, `${label} violates "${rule}": ...${m ? text.slice(Math.max(0, m.index - 60), m.index + 60) : ""}...`);
      }
    });
  }

  const REQUIRED: Array<[string, RegExp]> = [
    ["standard AES", /standard AES/],
    ["sender/recipient visibility", /sender and recipient( addresses)? stay visible/i],
    ["wrap/unwrap visibility", /wrap and unwrap amounts are visible on-chain/i],
    ["handles / MPC network storage", /Encrypted values are held by the MPC network, and the chain stores handles to them/],
  ];

  for (const label of ["how_to_transfer all", "README.md"]) {
    test(`${label}: contains required privacy facts`, () => {
      for (const [rule, re] of REQUIRED) assert.match(outputs[label]!, re, `${label} missing "${rule}"`);
    });
  }

  test("how_to_wrap: contains wrap/unwrap visibility and handle wording", () => {
    for (const k of ["how_to_wrap all", "how_to_wrap approve_and_wrap", "how_to_wrap wrap_with_permit", "how_to_wrap unwrap"]) {
      assert.match(outputs[k]!, /Wrap and unwrap amounts are visible on-chain/);
      assert.match(outputs[k]!, /sender and recipient addresses stay visible/);
      assert.match(outputs[k]!, /Encrypted values are held by the MPC network, and the chain stores handles to them/);
    }
  });

  test("how_to_transfer: auditor access uses the approved wording only", () => {
    for (const k of ["how_to_transfer all", "how_to_transfer typescript", "how_to_transfer python", "how_to_transfer solidity"]) {
      assert.ok(
        outputs[k]!.includes(
          "A holder can grant an auditor or regulator time-limited view access to their encrypted values, either across all contracts or for one token contract, through the on-chain ACL. Viewing access never gives the right to move funds.",
        ),
      );
      assert.match(outputs[k]!, /one-time FHE via garbled circuits/);
    }
  });

  // search_docs quotes the docs verbatim, so only its authored framing is held to every rule.
  // The quoted excerpts are checked for the observer rule (the docs#16 exclusions) and must
  // each carry the snapshot label.
  describe("search_docs output", () => {
    const SEARCH_QUERIES = ["auditor", "regulator", "observer", "selective disclosure", "view access", "ACL", "security", "fees"];
    for (const query of SEARCH_QUERIES) {
      test(`"${query}": authored lines follow every rule; excerpts carry no observer wording`, () => {
        const text = searchDocsTool({ query, limit: 15 }).text;
        const lines = text.split("\n");
        const excerpts = lines.filter((l) => l.startsWith("   Excerpt: "));
        const authored = lines
          .filter((l) => !l.startsWith("   Excerpt: "))
          .map((l) => l.replace(/^(\d+\. ).*$/, "$1")) // result headings are quoted page and section titles
          .join("\n")
          .replace(`"${query}"`, '"<query>"'); // the caller's own query is echoed back
        for (const [rule, re] of FORBIDDEN) {
          const m = re.exec(authored);
          assert.equal(m, null, `search_docs "${query}" framing violates "${rule}": ${m?.[0]}`);
        }
        for (const e of excerpts) {
          assert.doesNotMatch(e.replace(/unauthorized observers/gi, ""), /observer/i, `search_docs "${query}" excerpt: ${e.slice(0, 160)}`);
        }
        const results = (text.match(/^\d+\. /gm) ?? []).length;
        assert.equal((text.match(/^ {3}Note: Excerpt from the docs snapshot; the tool notes above take precedence\.$/gm) ?? []).length, results);
      });
    }
  });

  test("README.md documents the read-only model and all tools", () => {
    for (const name of Object.keys(TOOL_DEFINITIONS)) assert.ok(readme.includes(name), `README missing ${name}`);
    assert.match(readme, /no keys/i);
    assert.match(readme, /no signing/i);
    assert.match(readme, /no write actions/i);
    assert.match(readme, /no runtime network calls/i);
  });

  test("server.json matches package metadata", () => {
    const s = JSON.parse(serverJson);
    const pkg = JSON.parse(readFileSync(path.join(pkgRoot, "package.json"), "utf8"));
    assert.equal(s.name, "io.github.soda-mpc/soda-mcp");
    assert.equal(s.name, pkg.mcpName);
    assert.equal(s.version, pkg.version);
    assert.equal(s.title, "Soda Labs MCP Server");
    assert.equal(s.websiteUrl, "https://docs.sodalabs.xyz");
    assert.deepEqual(s.repository, { url: "https://github.com/soda-mpc/soda-sdk", source: "github", subfolder: "mcp" });
    assert.equal(s.packages.length, 1);
    assert.equal(s.packages[0].registryType, "npm");
    assert.equal(s.packages[0].identifier, pkg.name);
    assert.equal(s.packages[0].version, pkg.version);
    assert.deepEqual(s.packages[0].transport, { type: "stdio" });
  });

  test("package.json bin and main point at the compiled entrypoint", () => {
    const pkg = JSON.parse(readFileSync(path.join(pkgRoot, "package.json"), "utf8"));
    assert.equal(pkg.bin["soda-mcp"], "./dist/index.js");
    assert.equal(pkg.main, "./dist/index.js");
    const entry = readFileSync(path.join(pkgRoot, "dist", "index.js"), "utf8");
    assert.ok(entry.startsWith("#!/usr/bin/env node"));
  });
});
