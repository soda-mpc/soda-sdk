import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  getContractAddressesTool,
  howToTransferTool,
  howToWrapTool,
  listConfidentialTokensTool,
  listSupportedChainsTool,
  searchDocsTool,
} from "../src/tools.js";
import { searchDocs } from "../src/search.js";
import { resolveChain } from "../src/chains.js";

const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const EXPECTED_MAINNETS = [
  ["Ethereum", 1],
  ["Arbitrum One", 42161],
  ["Polygon PoS", 137],
  ["Avalanche C-Chain", 43114],
  ["Celo", 42220],
  ["Robinhood Chain", 4663],
  ["XDC Network", 50],
] as const;
const EXPECTED_TESTNETS = [
  ["Ethereum Sepolia", 11155111],
  ["Arbitrum Sepolia", 421614],
] as const;
const NOT_LIVE = ["Base", "COTI", "Optimism", "BSC", "BNB", "Solana"];

/** Collect every string value under keys that hold addresses. */
function collectAddresses(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string" && value.startsWith("0x")) out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectAddresses(v, out));
  else if (value && typeof value === "object") Object.values(value).forEach((v) => collectAddresses(v, out));
  return out;
}

describe("search_docs", () => {
  for (const query of ["ERC-7984", "GCACL", "prepareIT256", "wrap"]) {
    test(`returns relevant docs for "${query}"`, () => {
      const results = searchDocs(query, 5);
      assert.ok(results.length > 0, "expected at least one result");
      for (const r of results) {
        assert.ok(r.url.startsWith("https://docs.sodalabs.xyz"), `bad URL ${r.url}`);
        assert.ok(r.score > 0);
        assert.ok(r.excerpt.length > 0 && r.excerpt.length <= 410, `excerpt length ${r.excerpt.length}`);
      }
      const top = results[0]!;
      const haystack = `${top.title} ${top.section} ${top.excerpt}`.toLowerCase();
      const needle = query.toLowerCase();
      assert.ok(haystack.includes(needle), `top result should mention ${query}: ${top.title} > ${top.section}`);
    });
  }

  test("ERC-7984 query ranks the ERC-7984 page first", () => {
    assert.equal(searchDocs("ERC-7984", 3)[0]!.url, "https://docs.sodalabs.xyz/developer-guides/erc-7984-confidential-tokens");
  });

  test("GCACL query returns the contract addresses page", () => {
    assert.ok(searchDocs("GCACL", 5).some((r) => r.url.endsWith("/developer-guides/contract-addresses")));
  });

  test("respects limit and formats text output", () => {
    assert.equal(searchDocs("token", 2).length, 2);
    const text = searchDocsTool({ query: "EncryptToUser", limit: 3 }).text;
    assert.match(text, /URL: https:\/\/docs\.sodalabs\.xyz/);
    assert.match(text, /Score: /);
    assert.match(text, /Excerpt: /);
  });

  test("handles queries with no match", () => {
    const r = searchDocsTool({ query: "qwertyuiopasdf" });
    assert.match(r.text, /No documentation sections matched/);
  });
});

describe("list_supported_chains", () => {
  test("returns exactly the 7 live mainnets with mainnet proxy", () => {
    const out = JSON.parse(listSupportedChainsTool({ include_testnets: false }).text);
    const chains = out.mainnets.chains as Array<{ name: string; chainId: number; environment: string; httpProxy: string; sourceUrls: string[] }>;
    assert.deepEqual(
      chains.map((c) => [c.name, c.chainId]),
      EXPECTED_MAINNETS.map(([n, id]) => [n, id]),
    );
    for (const c of chains) {
      assert.equal(c.environment, "mainnet");
      assert.equal(c.httpProxy, "https://proxy.bubble.sodalabs.xyz");
      assert.ok(c.sourceUrls.every((u) => u.startsWith("https://docs.sodalabs.xyz/")));
    }
    assert.equal(out.testnets, undefined);
  });

  test("lists testnets separately by default", () => {
    const out = JSON.parse(listSupportedChainsTool({}).text);
    assert.equal(out.mainnets.chains.length, 7);
    assert.deepEqual(
      out.testnets.chains.map((c: { name: string; chainId: number }) => [c.name, c.chainId]),
      EXPECTED_TESTNETS.map(([n, id]) => [n, id]),
    );
    for (const c of out.testnets.chains) {
      assert.equal(c.environment, "testnet");
      assert.equal(c.httpProxy, "https://proxy.testnet.bubble.sodalabs.xyz");
    }
  });

  test("never lists other chains as live", () => {
    const text = listSupportedChainsTool({ include_testnets: true }).text;
    for (const name of NOT_LIVE) {
      assert.ok(!new RegExp(`\\b${name}\\b`, "i").test(text), `${name} must not appear`);
    }
  });
});

describe("get_contract_addresses", () => {
  test("returns valid addresses for all 7 mainnets and 2 testnets", () => {
    const out = JSON.parse(getContractAddressesTool({}).text);
    assert.equal(out.mainnets.length, 7);
    assert.equal(out.testnets.length, 2);
    for (const c of [...out.mainnets, ...out.testnets]) {
      for (const k of ["GCHandler", "GCACL", "GCVerifier"]) assert.match(c.hostContracts[k], ADDRESS_RE, `${c.name} ${k}`);
      for (const k of ["factory", "tokenImplementation", "notePoolImplementation"]) assert.match(c.erc7984[k], ADDRESS_RE, `${c.name} ${k}`);
      assert.match(c.note, /MpcCore\.sol/);
      assert.match(c.note, /@sodalabs\/bubble-core-contracts/);
      assert.ok(c.sourceUrls.includes("https://docs.sodalabs.xyz/developer-guides/contract-addresses"));
      assert.ok(c.sourceUrls.includes("https://docs.sodalabs.xyz/developer-guides/erc-7984-confidential-tokens"));
    }
    for (const a of collectAddresses(out)) assert.match(a, ADDRESS_RE);
  });

  test("returns exact documented addresses", () => {
    const eth = JSON.parse(getContractAddressesTool({ chain: "1" }).text);
    assert.equal(eth.hostContracts.GCHandler, "0x5a86e46958A1DB4eb00c19B7CE0FD7ea3801c960");
    assert.equal(eth.erc7984.factory, "0x3f5DA9d8B00CfeA0724606c55e6F664BBDE94b8E");
    const arbSep = JSON.parse(getContractAddressesTool({ chain: "arbitrum-sepolia" }).text);
    assert.equal(arbSep.hostContracts.GCVerifier, "0x7cF497aAb98C3f37300169187FA43C7fD5584Ff0");
    assert.equal(arbSep.httpProxy, "https://proxy.testnet.bubble.sodalabs.xyz");
  });

  const aliasCases: Array<[string, number]> = [
    ["arbitrum", 42161], ["42161", 42161], ["arb", 42161], ["Arbitrum One", 42161],
    ["eth", 1], ["ethereum", 1], ["1", 1],
    ["matic", 137], ["polygon", 137], ["avax", 43114], ["celo", 42220],
    ["xdc", 50], ["50", 50], ["robinhood", 4663], ["4663", 4663],
    ["sepolia", 11155111], ["arbitrum-sepolia", 421614], ["Arbitrum Sepolia", 421614], ["0xa4b1", 42161],
  ];
  for (const [alias, id] of aliasCases) {
    test(`resolves "${alias}" to chain ${id}`, () => {
      assert.equal(resolveChain(alias)?.chainId, id);
      const r = getContractAddressesTool({ chain: alias });
      assert.equal(r.isError, undefined);
      assert.equal(JSON.parse(r.text).chainId, id);
    });
  }

  for (const unknown of ["base", "optimism", "solana", "bsc", "coti", "999999", "not-a-chain"]) {
    test(`rejects unknown chain "${unknown}" with a helpful message`, () => {
      const r = getContractAddressesTool({ chain: unknown });
      assert.equal(r.isError, true);
      assert.match(r.text, /Unknown chain/);
      for (const [name, id] of [...EXPECTED_MAINNETS, ...EXPECTED_TESTNETS]) {
        assert.ok(r.text.includes(name), `should list ${name}`);
        assert.ok(r.text.includes(String(id)), `should list ${id}`);
      }
    });
  }
});

describe("list_confidential_tokens", () => {
  test("returns all mainnet tokens with valid addresses and source URL", () => {
    const out = JSON.parse(listConfidentialTokensTool({}).text);
    assert.equal(out.sourceUrl, "https://docs.sodalabs.xyz/developer-guides/erc-7984-confidential-tokens");
    assert.deepEqual(
      out.chains.map((c: { chain: string }) => c.chain),
      EXPECTED_MAINNETS.map(([n]) => n),
    );
    let count = 0;
    for (const c of out.chains) {
      assert.ok(c.tokens.length > 0, `${c.chain} has tokens`);
      for (const k of ["factory", "tokenImplementation", "notePoolImplementation"]) assert.match(c[k], ADDRESS_RE);
      for (const t of c.tokens) {
        count++;
        assert.ok(t.underlyingSymbol.length > 0);
        for (const k of ["token", "tokenForwarder", "notePool", "poolForwarder", "underlying"]) {
          assert.match(t[k], ADDRESS_RE, `${c.chain} ${t.underlyingSymbol} ${k}`);
        }
      }
    }
    assert.equal(count, 28);
  });

  test("includes known documented tokens", () => {
    const out = JSON.parse(listConfidentialTokensTool({ chain: "eth" }).text);
    const usdc = out.chains[0].tokens.find((t: { underlyingSymbol: string }) => t.underlyingSymbol === "USDC");
    assert.equal(usdc.token, "0x9F881413e0c37B5ED4a52d0A0AC8cd87c9bFcee9");
    assert.equal(usdc.underlying, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    const celo = JSON.parse(listConfidentialTokensTool({ chain: "celo" }).text);
    assert.ok(celo.chains[0].tokens.some((t: { underlyingSymbol: string }) => t.underlyingSymbol === "G$"));
  });

  test("excludes testnets by default and includes them on request", () => {
    const def = JSON.parse(listConfidentialTokensTool({}).text);
    assert.ok(def.chains.every((c: { environment: string }) => c.environment === "mainnet"));
    const all = JSON.parse(listConfidentialTokensTool({ include_testnets: true }).text);
    assert.equal(all.chains.length, 9);
  });

  test("returns a specific testnet even when include_testnets is false", () => {
    const out = JSON.parse(listConfidentialTokensTool({ chain: "sepolia", include_testnets: false }).text);
    assert.equal(out.chains.length, 1);
    assert.equal(out.chains[0].chainId, 11155111);
    assert.ok(out.chains[0].tokens.length > 0);
  });

  test("rejects unknown chain", () => {
    const r = listConfidentialTokensTool({ chain: "base" });
    assert.equal(r.isError, true);
  });
});

describe("how_to_wrap", () => {
  const methods = ["approve_and_wrap", "wrap_with_permit", "unwrap", "all"] as const;
  for (const method of methods) {
    test(`method=${method}`, () => {
      const text = howToWrapTool({ method }).text;
      assert.match(text, /rate\(\) == 1/);
      assert.match(text, /Wrap and unwrap amounts are visible on-chain/);
      assert.match(text, /Fee-on-transfer and rebasing underlying tokens are not supported/);
      assert.match(text, /https:\/\/docs\.sodalabs\.xyz\/developer-guides\/erc-7984-confidential-tokens/);
      if (method === "approve_and_wrap" || method === "all") {
        assert.match(text, /approve\(/);
        assert.match(text, /wrap\(to, amount\)/);
      }
      if (method === "wrap_with_permit" || method === "all") {
        assert.match(text, /wrapWithPermit\(to, amount, deadline, v, r, s\)/);
        assert.match(text, /EIP-2612/);
      }
      if (method === "unwrap" || method === "all") {
        assert.match(text, /unwrap\(from, to, amount\)/);
        assert.match(text, /finalizeUnwrap/);
        assert.match(text, /claimUnwrapped\(unwrapRequestId\)/);
      }
      if (method === "approve_and_wrap") assert.doesNotMatch(text, /wrapWithPermit\(to/);
      if (method === "unwrap") assert.doesNotMatch(text, /## Method 1/);
    });
  }

  test("Solidity example restricts wrapping to the owner, fixes the wrapper and resets the approval", () => {
    const text = howToWrapTool({ method: "approve_and_wrap" }).text;
    const sol = text.slice(text.indexOf("contract WrapExample"));
    assert.match(sol, /IConfidentialERC20Wrapper public immutable wrapper;/);
    assert.match(sol, /function wrapFor\(address to, uint256 amount\) external \{\n\s+require\(msg\.sender == owner, "not owner"\);/);
    assert.match(sol, /wrapper\.wrap\(to, amount\);\n\s+token\.forceApprove\(address\(wrapper\), 0\);/);
    assert.doesNotMatch(text, /function wrapFor\(IConfidentialERC20Wrapper/);
  });

  test("includes chain-specific addresses", () => {
    const text = howToWrapTool({ method: "all", chain: "arbitrum" }).text;
    assert.match(text, /Arbitrum One \(chain ID 42161/);
    assert.ok(text.includes("0xFE8A4F5298b78270E82c604C480710B489C2B981"));
  });

  test("rejects unknown chain", () => {
    assert.equal(howToWrapTool({ chain: "base" }).isError, true);
  });
});

describe("how_to_transfer", () => {
  const langs = ["typescript", "python", "solidity", "all"] as const;
  for (const language of langs) {
    test(`language=${language}`, () => {
      const text = howToTransferTool({ language }).text;
      assert.match(text, /https:\/\/proxy\.bubble\.sodalabs\.xyz/);
      assert.match(text, /reconstructUserKey/);
      assert.match(text, /prepareIT256/);
      assert.match(text, /prepare_IT_256/);
      assert.match(text, /confidentialTransfer\(to, amount, data\)/);
      assert.match(text, /abi\.encode\(itUint256\)/);
      assert.match(text, /keccak256\(data\)/);
      assert.match(text, /confidentialBalanceOf\(account\)/);
      assert.match(text, /EncryptToUser/);
      assert.match(text, /mpc_signatures/);
      assert.match(text, /GCVerifier/);
      assert.match(text, /standard AES/);
      assert.match(text, /one-time FHE via garbled circuits/);
      assert.match(text, /sender and recipient addresses stay visible/);
      assert.ok(
        text.includes("A holder can grant an auditor or regulator time-limited view access to their encrypted values, either across all contracts or for one token contract, through the on-chain ACL. Viewing access never gives the right to move funds."),
      );
      // exact soda-bubble-sdk signatures (3 arguments, no signing key and no eip191 flag)
      assert.match(text, /\/\/ soda-bubble-sdk, ts\/crypto\.ts\nexport function prepareIT256\(\n  plaintext: bigint,\n  userAesKey: Buffer,\n  userAddress: Buffer,\n\): \{ userAddress: Buffer; ciphertext: \{ ciphertextHigh: bigint; ciphertextLow: bigint \} \}/);
      assert.ok(text.includes("`prepareIT256(plaintext, userAesKey, userAddress)` from `soda-bubble-sdk`. Python: `prepare_IT_256(plaintext, user_aes_key, sender)`."));
      assert.doesNotMatch(text, /eip191|signingKey|signing_key|getFuncSig|gcevm-sdk|hashFunc|func_sig/i);
      assert.ok(text.includes("https://github.com/soda-mpc/soda-sdk/blob/bubble/ts/crypto.ts"));
      assert.ok(text.includes("https://github.com/soda-mpc/soda-sdk/blob/bubble/python/soda_python_sdk/crypto.py"));
      assert.doesNotMatch(text, /blob\/master/);
      if (language === "typescript") {
        assert.match(text, /```ts/);
        assert.doesNotMatch(text, /```python/);
        assert.doesNotMatch(text, /```solidity/);
      }
      if (language === "python") {
        assert.match(text, /```python/);
        assert.doesNotMatch(text, /```solidity/);
      }
      if (language === "solidity") {
        assert.match(text, /```solidity/);
        assert.doesNotMatch(text, /```python/);
        // The handle-forwarding example is owner-only and uses a fixed token.
        assert.match(text, /IERC7984 public immutable token;/);
        assert.match(text, /function pay\(address to, bytes32 handle\) external \{\n\s+require\(msg\.sender == owner, "not owner"\);\n\s+token\.confidentialTransfer\(to, handle\);/);
        assert.doesNotMatch(text, /function pay\(IERC7984/);
      }
      if (language === "all") {
        assert.match(text, /```python/);
        assert.match(text, /```solidity/);
      }
    });
  }
});
