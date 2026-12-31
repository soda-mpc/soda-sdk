import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface DocSection {
  heading: string;
  content: string;
}

export interface DocPage {
  title: string;
  url: string;
  sections: DocSection[];
}

export interface DocsIndex {
  generatedAt: string;
  sourceUrl: string;
  pages: DocPage[];
}

export interface HostContracts {
  GCHandler: string;
  GCACL: string;
  GCVerifier: string;
}

export interface ConfidentialToken {
  symbol: string;
  token: string;
  tokenForwarder: string;
  notePool: string;
  poolForwarder: string;
  underlying: string;
}

export interface Erc7984Deployment {
  factory: string;
  tokenImplementation: string;
  notePoolImplementation: string;
  tokens: ConfidentialToken[];
}

export type Environment = "mainnet" | "testnet";

export interface ChainEntry {
  key: string;
  name: string;
  chainId: number;
  environment: Environment;
  proxy: string;
  aliases: string[];
  docsLabels: { contractAddresses: string; erc7984: string };
  hostContracts: HostContracts;
  erc7984: Erc7984Deployment;
}

export interface ContractsData {
  generatedAt: string;
  sourceUrl: string;
  sources: { contractAddresses: string; erc7984: string };
  environments: Record<Environment, { proxy: string }>;
  chains: ChainEntry[];
}

/**
 * Locate the bundled data/ directory. Compiled files live in dist/src/, so the package
 * root is two levels up; walking upward also covers running from other layouts.
 */
export function resolveDataDir(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 5; i++) {
    const candidate = path.join(dir, "data");
    if (existsSync(path.join(candidate, "docs-index.json")) && existsSync(path.join(candidate, "contracts.json"))) {
      return candidate;
    }
    dir = path.dirname(dir);
  }
  throw new Error("Could not find data/docs-index.json and data/contracts.json. Run `npm run build:index`.");
}

let docsCache: DocsIndex | undefined;
let contractsCache: ContractsData | undefined;

export function loadDocsIndex(): DocsIndex {
  if (!docsCache) {
    docsCache = JSON.parse(readFileSync(path.join(resolveDataDir(), "docs-index.json"), "utf8")) as DocsIndex;
  }
  return docsCache;
}

export function loadContracts(): ContractsData {
  if (!contractsCache) {
    contractsCache = JSON.parse(readFileSync(path.join(resolveDataDir(), "contracts.json"), "utf8")) as ContractsData;
  }
  return contractsCache;
}
