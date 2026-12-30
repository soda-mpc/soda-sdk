import { z } from "zod";
import { allChains, mainnets, resolveChain, testnets, unknownChainMessage } from "./chains.js";
import type { ChainEntry } from "./data.js";
import { FACTS, MAINNET_PROXY, TESTNET_PROXY, URLS } from "./facts.js";
import { howToTransfer, howToWrap, type TransferLanguage, type WrapMethod } from "./guides.js";
import { MAX_CHAIN_LENGTH, MAX_QUERY_LENGTH, capResponse, truncate } from "./limits.js";
import { formatSearchResults, searchDocs } from "./search.js";

export interface ToolResult {
  text: string;
  isError?: boolean;
}

const json = (value: unknown): ToolResult => ({ text: capResponse(JSON.stringify(value, null, 2)) });

/** Shared schema for chain inputs: bounded length so the value can be resolved and echoed safely. */
const chainSchema = () => z.string().max(MAX_CHAIN_LENGTH);

const SOURCE_URLS = [URLS.contractAddresses, URLS.erc7984];

// ---------------------------------------------------------------------------
// Tool implementations (pure functions, used by the MCP server and by tests)

export function searchDocsTool(args: { query: string; limit?: number }): ToolResult {
  // The schema enforces these bounds; they are repeated here for direct callers.
  const limit = Math.min(15, Math.max(1, Math.trunc(args.limit ?? 5)));
  const query = truncate(args.query, MAX_QUERY_LENGTH, "");
  return { text: capResponse(formatSearchResults(query, searchDocs(query, limit))) };
}

function chainSummary(c: ChainEntry) {
  return {
    name: c.name,
    chainId: c.chainId,
    environment: c.environment,
    httpProxy: c.proxy,
    sourceUrls: SOURCE_URLS,
  };
}

export function listSupportedChainsTool(args: { include_testnets?: boolean } = {}): ToolResult {
  const includeTestnets = args.include_testnets ?? true;
  const out: Record<string, unknown> = {
    mainnets: {
      environment: "mainnet",
      httpProxy: MAINNET_PROXY,
      chains: mainnets().map(chainSummary),
    },
  };
  if (includeTestnets) {
    out.testnets = {
      environment: "testnet",
      httpProxy: TESTNET_PROXY,
      chains: testnets().map(chainSummary),
    };
  }
  out.notes = [
    "These are the only chains Bubble supports. Chains not listed here are not supported.",
    FACTS.environments,
    FACTS.handles,
  ];
  out.sourceUrls = [URLS.contractAddresses, URLS.erc7984, URLS.httpApi];
  return json(out);
}

function chainAddresses(c: ChainEntry) {
  return {
    name: c.name,
    chainId: c.chainId,
    environment: c.environment,
    httpProxy: c.proxy,
    hostContracts: { ...c.hostContracts },
    erc7984: {
      factory: c.erc7984.factory,
      tokenImplementation: c.erc7984.tokenImplementation,
      notePoolImplementation: c.erc7984.notePoolImplementation,
      tokenSymbols: c.erc7984.tokens.map((t) => t.symbol),
    },
    note: FACTS.mpcCore,
    sourceUrls: SOURCE_URLS,
  };
}

export function getContractAddressesTool(args: { chain?: string } = {}): ToolResult {
  if (args.chain !== undefined && args.chain.trim() !== "") {
    const c = resolveChain(args.chain);
    if (!c) return { text: capResponse(unknownChainMessage(args.chain)), isError: true };
    return json(chainAddresses(c));
  }
  return json({
    mainnets: mainnets().map(chainAddresses),
    testnets: testnets().map(chainAddresses),
    note: FACTS.mpcCore,
    sourceUrls: SOURCE_URLS,
  });
}

function chainTokens(c: ChainEntry) {
  return {
    chain: c.name,
    chainId: c.chainId,
    environment: c.environment,
    factory: c.erc7984.factory,
    tokenImplementation: c.erc7984.tokenImplementation,
    notePoolImplementation: c.erc7984.notePoolImplementation,
    tokens: c.erc7984.tokens.map((t) => ({
      underlyingSymbol: t.symbol,
      token: t.token,
      tokenForwarder: t.tokenForwarder,
      notePool: t.notePool,
      poolForwarder: t.poolForwarder,
      underlying: t.underlying,
    })),
  };
}

const TOKEN_NOTES = [
  FACTS.oneToOne,
  FACTS.amountsHidden,
  FACTS.wrapVisible,
  FACTS.handles,
  "The token address is the ERC-7984 wrapper: wrap and unwrap are called on it. Each token and note pool has its own trusted forwarder (ERC-2771) for gasless calls.",
  "Avalanche C-Chain, Robinhood Chain and XDC Network share factory and implementation addresses, and reuse some token, forwarder and note pool addresses. The underlying tokens differ, so always match on chain ID.",
];

export function listConfidentialTokensTool(args: { chain?: string; include_testnets?: boolean } = {}): ToolResult {
  const includeTestnets = args.include_testnets ?? false;
  let chains: ChainEntry[];
  if (args.chain !== undefined && args.chain.trim() !== "") {
    const c = resolveChain(args.chain);
    if (!c) return { text: capResponse(unknownChainMessage(args.chain)), isError: true };
    chains = [c]; // an explicitly requested testnet is returned even if include_testnets is false
  } else {
    chains = includeTestnets ? allChains() : mainnets();
  }
  const notes = [...TOKEN_NOTES];
  if (chains.some((c) => c.environment === "testnet")) {
    notes.push("Testnet tokens wrap mock versions of the underlying assets, except WETH, which wraps the chain's WETH.");
  }
  return json({
    standard: "ERC-7984",
    chains: chains.map(chainTokens),
    notes,
    sourceUrl: URLS.erc7984,
  });
}

export function howToWrapTool(args: { method?: WrapMethod; chain?: string } = {}): ToolResult {
  let chain: ChainEntry | undefined;
  if (args.chain !== undefined && args.chain.trim() !== "") {
    chain = resolveChain(args.chain);
    if (!chain) return { text: capResponse(unknownChainMessage(args.chain)), isError: true };
  }
  return { text: capResponse(howToWrap(args.method ?? "all", chain)) };
}

export function howToTransferTool(args: { language?: TransferLanguage } = {}): ToolResult {
  return { text: capResponse(howToTransfer(args.language ?? "all")) };
}

// ---------------------------------------------------------------------------
// Tool definitions (names, descriptions, schemas)

export const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

export const TOOL_DEFINITIONS = {
  search_docs: {
    title: "Search Soda Labs docs",
    description:
      "Search a bundled snapshot of the Soda Labs Bubble documentation (docs.sodalabs.xyz). Returns matching sections with page title, source URL, section heading, relevance score and a short excerpt, each labeled as an excerpt from the docs snapshot. Works offline.",
    inputSchema: {
      query: z
        .string()
        .min(1)
        .max(MAX_QUERY_LENGTH)
        .describe("Search terms (up to 200 characters), for example \"ERC-7984 wrap\", \"GCACL\" or \"prepareIT256\"."),
      limit: z.number().int().min(1).max(15).optional().default(5).describe("Maximum number of results (1-15, default 5)."),
    },
  },
  list_supported_chains: {
    title: "List supported chains",
    description:
      "List the chains where Soda Labs Bubble is live: 7 mainnets (Ethereum, Arbitrum One, Polygon PoS, Avalanche C-Chain, Celo, Robinhood Chain, XDC Network) and, optionally, 2 testnets (Ethereum Sepolia, Arbitrum Sepolia), with chain IDs, environment and HTTP proxy.",
    inputSchema: {
      include_testnets: z.boolean().optional().default(true).describe("Also list the testnets (default true)."),
    },
  },
  get_contract_addresses: {
    title: "Get Bubble contract addresses",
    description:
      "Get the Bubble host contracts (GCHandler, GCACL, GCVerifier), HTTP proxy and ERC-7984 factory and implementation addresses for a chain, extracted from the official docs. Accepts a chain name, alias (eth, arb, matic, avax, celo, xdc, robinhood, sepolia, arbitrum-sepolia) or chain ID. Omit chain to get every supported chain.",
    inputSchema: {
      chain: chainSchema().optional().describe("Chain name, alias or chain ID, for example \"arbitrum\", \"42161\" or \"sepolia\". Omit for all chains."),
    },
  },
  list_confidential_tokens: {
    title: "List ERC-7984 confidential tokens",
    description:
      "List the deployed Soda ERC-7984 confidential tokens: underlying symbol, token (wrapper) address, token forwarder, note pool, pool forwarder and underlying ERC-20 address, plus factory and implementation addresses. Mainnets by default.",
    inputSchema: {
      chain: chainSchema().optional().describe("Chain name, alias or chain ID. A testnet named here is returned even when include_testnets is false."),
      include_testnets: z.boolean().optional().default(false).describe("Include testnet tokens when no chain is given (default false)."),
    },
  },
  how_to_wrap: {
    title: "How to wrap and unwrap ERC-7984 tokens",
    description:
      "Step-by-step guide with ethers.js and Solidity snippets for wrapping an ERC-20 into its Soda ERC-7984 confidential token (approve + wrap, or wrapWithPermit) and unwrapping it (unwrap, finalizeUnwrap, claimUnwrapped). Wrap and unwrap amounts are visible on-chain.",
    inputSchema: {
      method: z
        .enum(["approve_and_wrap", "wrap_with_permit", "unwrap", "all"])
        .optional()
        .default("all")
        .describe("Which flow to explain (default all)."),
      chain: chainSchema().optional().describe("Optional chain name, alias or chain ID to include that chain's token addresses."),
    },
  },
  how_to_transfer: {
    title: "How to make confidential ERC-7984 transfers",
    description:
      "Step-by-step guide for confidential ERC-7984 transfers on Soda Bubble: onboarding through the Bubble HTTP API to get the user's standard AES key, encrypting amounts with prepareIT256(plaintext, userAesKey, userAddress) / prepare_IT_256(plaintext, user_aes_key, sender) from soda-bubble-sdk, calling confidentialTransfer, and reading balances. ERC-7984 hides amounts and balances; sender and recipient stay visible.",
    inputSchema: {
      language: z
        .enum(["typescript", "python", "solidity", "all"])
        .optional()
        .default("all")
        .describe("Language for the code snippets (default all)."),
    },
  },
} as const;

export type ToolName = keyof typeof TOOL_DEFINITIONS;
export const TOOL_NAMES = Object.keys(TOOL_DEFINITIONS) as ToolName[];
