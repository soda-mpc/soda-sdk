#!/usr/bin/env node
// Build-time indexer for the Soda Labs docs.
//
// Reads llms-full.txt (from --file <path> or by fetching the public URL) and writes:
//   data/docs-index.json  - every H1 page split into sections, MDX cleaned to plain text
//   data/contracts.json   - host contracts and ERC-7984 tables, extracted verbatim
//
// The MCP server itself never touches the network: it only reads these two files.
// Passages listed in EXCLUSIONS are left out of docs-index.json (never rewritten).
// When fetching, only https://docs.sodalabs.xyz is contacted (see fetchDocsText).

import { readFile, writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SOURCE_URL = "https://docs.sodalabs.xyz/llms-full.txt";
const DOCS_BASE = "https://docs.sodalabs.xyz";
const CONTRACT_ADDRESSES_URL = `${DOCS_BASE}/developer-guides/contract-addresses`;
const ERC7984_URL = `${DOCS_BASE}/developer-guides/erc-7984-confidential-tokens`;
const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;

const MAINNET_PROXY = "https://proxy.bubble.sodalabs.xyz";
const TESTNET_PROXY = "https://proxy.testnet.bubble.sodalabs.xyz";

// The chains this server knows about. `hostTitle` is the code block title on the
// Contract addresses page; `ercName` is the heading on the ERC-7984 page.
const EXPECTED_CHAINS = [
  { key: "ethereum", name: "Ethereum", chainId: 1, environment: "mainnet", hostTitle: "Ethereum", ercName: "Ethereum", aliases: ["eth", "ethereum", "mainnet", "ethereum-mainnet", "homestead"] },
  { key: "arbitrum-one", name: "Arbitrum One", chainId: 42161, environment: "mainnet", hostTitle: "Arbitrum", ercName: "Arbitrum One", aliases: ["arb", "arbitrum", "arbitrum-one", "arb1", "arbitrum one"] },
  { key: "polygon-pos", name: "Polygon PoS", chainId: 137, environment: "mainnet", hostTitle: "Polygon", ercName: "Polygon PoS", aliases: ["polygon", "matic", "pol", "polygon-pos", "polygon pos"] },
  { key: "avalanche-c-chain", name: "Avalanche C-Chain", chainId: 43114, environment: "mainnet", hostTitle: "Avalanche", ercName: "Avalanche C-Chain", aliases: ["avax", "avalanche", "avalanche-c-chain", "c-chain", "avalanche c-chain"] },
  { key: "celo", name: "Celo", chainId: 42220, environment: "mainnet", hostTitle: "Celo", ercName: "Celo", aliases: ["celo"] },
  { key: "robinhood-chain", name: "Robinhood Chain", chainId: 4663, environment: "mainnet", hostTitle: "Robinhood Chain", ercName: "Robinhood Chain", aliases: ["robinhood", "robinhood-chain", "robinhood chain", "hood"] },
  { key: "xdc-network", name: "XDC Network", chainId: 50, environment: "mainnet", hostTitle: "XDC Network", ercName: "XDC Network", aliases: ["xdc", "xdc-network", "xdc network", "xinfin"] },
  { key: "ethereum-sepolia", name: "Ethereum Sepolia", chainId: 11155111, environment: "testnet", hostTitle: "Sepolia", ercName: "Ethereum Sepolia", aliases: ["sepolia", "ethereum-sepolia", "eth-sepolia", "ethereum sepolia"] },
  { key: "arbitrum-sepolia", name: "Arbitrum Sepolia", chainId: 421614, environment: "testnet", hostTitle: "Arbitrum Sepolia", ercName: "Arbitrum Sepolia", aliases: ["arbitrum-sepolia", "arb-sepolia", "arbitrum sepolia", "arb sepolia"] },
];

// ---------------------------------------------------------------------------
// CLI

function parseArgs(argv) {
  const args = { file: null, out: null, generatedAt: null };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--file") args.file = argv[++i];
    else if (argv[i].startsWith("--file=")) args.file = argv[i].slice("--file=".length);
    else if (argv[i] === "--out") args.out = argv[++i];
    else if (argv[i] === "--generated-at") args.generatedAt = argv[++i];
    else if (argv[i] === "--help" || argv[i] === "-h") {
      console.log("Usage: node scripts/build-docs-index.mjs [--file <path/to/llms-full.txt>] [--out <data dir>] [--generated-at <ISO timestamp>]");
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${argv[i]}`);
    }
  }
  if (args.file === undefined || args.file === "") throw new Error("--file requires a path");
  if (args.generatedAt !== null && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/.test(args.generatedAt ?? "")) {
    throw new Error("--generated-at requires an ISO timestamp such as 2026-12-30T22:54:44.495Z");
  }
  return args;
}

async function loadSource(file) {
  if (file) return readFile(file, "utf8");
  return fetchDocsText(SOURCE_URL);
}

// ---------------------------------------------------------------------------
// Network access (build time only)
//
// Only https://docs.sodalabs.xyz may be contacted. Redirects are handled manually so every
// hop is checked before it is requested: a redirect to any other origin (another host, http,
// a non-default port, or a URL with credentials) fails the build without being fetched.

export const ALLOWED_ORIGIN = DOCS_BASE;
export const MAX_REDIRECTS = 5;

function describeUrl(value) {
  const s = JSON.stringify(String(value));
  return s.length > 200 ? `${s.slice(0, 197)}...` : s;
}

/** Return the parsed URL if it is on https://docs.sodalabs.xyz, otherwise throw. */
export function assertDocsUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`Refusing invalid URL ${describeUrl(value)}`);
  }
  if (url.origin !== ALLOWED_ORIGIN || url.protocol !== "https:" || url.username || url.password) {
    throw new Error(`Refusing URL ${describeUrl(value)}: only ${ALLOWED_ORIGIN} is allowed`);
  }
  return url;
}

/**
 * Fetch a docs URL as text with redirect: "manual", following at most MAX_REDIRECTS hops and
 * only when each hop stays on https://docs.sodalabs.xyz. `fetchImpl` is injectable for tests.
 */
export async function fetchDocsText(startUrl, { fetchImpl = globalThis.fetch, maxRedirects = MAX_REDIRECTS } = {}) {
  let current = assertDocsUrl(startUrl).href;
  for (let hops = 0; ; hops++) {
    const res = await fetchImpl(current, { redirect: "manual" });
    if (res.type === "opaqueredirect") {
      throw new Error(`Fetching ${describeUrl(current)} returned an opaque redirect that cannot be checked`);
    }
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      await res.body?.cancel().catch(() => {});
      if (!location) throw new Error(`Fetching ${describeUrl(current)} returned HTTP ${res.status} without a Location header`);
      if (hops >= maxRedirects) throw new Error(`Too many redirects (more than ${maxRedirects}) starting at ${describeUrl(startUrl)}`);
      let next;
      try {
        next = new URL(location, current).href;
      } catch {
        throw new Error(`Refusing redirect from ${describeUrl(current)} to invalid location ${describeUrl(location)}`);
      }
      try {
        assertDocsUrl(next);
      } catch {
        throw new Error(`Refusing redirect from ${describeUrl(current)} to ${describeUrl(next)}: only ${ALLOWED_ORIGIN} is allowed`);
      }
      current = next;
      continue;
    }
    // Defense in depth: if a fetch implementation followed a redirect anyway, reject an off-host final URL.
    if (res.url) assertDocsUrl(res.url);
    if (!res.ok) throw new Error(`Fetching ${describeUrl(current)} failed: HTTP ${res.status}`);
    return res.text();
  }
}

// ---------------------------------------------------------------------------
// Page splitting

const H1_RE = /^# (.+?) \((https:\/\/docs\.sodalabs\.xyz[^)\s]*)\)\s*$/;
const FENCE_RE = /^\s*(```|~~~)/;

/** Split llms-full.txt into raw pages, ignoring "#" lines inside fenced code. */
export function splitPages(text) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const pages = [];
  let current = null;
  let inFence = false;
  for (const line of lines) {
    if (FENCE_RE.test(line)) inFence = !inFence;
    const m = !inFence && H1_RE.exec(line);
    if (m) {
      current = { title: m[1].trim(), url: m[2], lines: [] };
      pages.push(current);
      continue;
    }
    if (current) current.lines.push(line);
  }
  return pages;
}

export function cleanHeading(h) {
  return h
    .replace(/\s*\[#[^\]]*\]\s*$/, "")
    .replace(/&#x2A;/gi, "*")
    .replace(/\*\*/g, "")
    .replace(/\\([_*#\[\]()])/g, "$1")
    .trim();
}

function absolutize(href) {
  if (/^https?:\/\//.test(href)) return href;
  return DOCS_BASE + (href.startsWith("/") ? href : `/${href}`);
}

function attr(tag, name) {
  const m = new RegExp(`${name}=(?:"([^"]*)"|'([^']*)'|\\{([^}]*)\\})`).exec(tag);
  return m ? (m[1] ?? m[2] ?? m[3] ?? "") : null;
}

/** Convert MDX/JSX components into readable plain text. Code fences are left untouched. */
export function cleanMdx(body) {
  const out = [];
  let inFence = false;
  for (let line of body.split("\n")) {
    if (FENCE_RE.test(line)) {
      inFence = !inFence;
      out.push(line.replace(/^\s{0,4}/, ""));
      continue;
    }
    if (inFence) {
      out.push(line.replace(/^ {0,4}/, ""));
      continue;
    }
    line = line.replace(/&#x2A;/gi, "*").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
    // Callouts
    line = line.replace(/<Callout\b([^>]*)>/g, (_, attrs) => {
      const type = (attr(attrs, "type") || "info").toLowerCase();
      const label = type === "warn" || type === "warning" ? "Warning:" : type === "error" ? "Important:" : "Note:";
      const title = attr(attrs, "title");
      return title ? `${label} ${title}. ` : `${label} `;
    });
    line = line.replace(/<\/Callout>/g, "");
    // Tabs
    line = line.replace(/<Tabs\b[^>]*>/g, "").replace(/<\/Tabs>/g, "");
    line = line.replace(/<Tab\b([^>]*)>/g, (_, attrs) => {
      const v = (attr(attrs, "value") || "").replace(/^'+|'+$/g, "");
      return v ? `${v}:` : "";
    });
    line = line.replace(/<\/Tab>/g, "");
    // Cards
    line = line.replace(/<Cards\b[^>]*>/g, "").replace(/<\/Cards>/g, "");
    line = line.replace(/<Card\b((?:[^>"']|"[^"]*"|'[^']*')*?)\/?>/g, (_, attrs) => {
      const title = attr(attrs, "title") || "";
      const href = attr(attrs, "href");
      return `- ${title}${href ? ` (${absolutize(href)})` : ""}${/\/\s*$/.test(attrs) ? "" : ":"}`;
    });
    line = line.replace(/<\/Card>/g, "");
    // Images and stray icon components
    line = line.replace(/<img\b[^>]*?alt="([^"]*)"[^>]*\/?>/g, (_, alt) => `[Image: ${alt}]`);
    line = line.replace(/<[A-Z][A-Za-z]*\s*\/>/g, "");
    // Relative doc links -> absolute
    line = line.replace(/\]\((\/[^)\s]*)\)/g, (_, href) => `](${absolutize(href)})`);
    out.push(line.replace(/^ {0,4}/, "").replace(/\s+$/, ""));
  }
  return out.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

const SECTION_RE = /^(#{2,6})\s+(.+?)\s*$/;

/** Split a page body into sections at H2-H6 headings (outside code fences). */
export function splitSections(title, lines) {
  const sections = [];
  let current = { heading: title, lines: [] };
  let inFence = false;
  for (const line of lines) {
    if (FENCE_RE.test(line)) inFence = !inFence;
    const m = !inFence && SECTION_RE.exec(line);
    if (m) {
      sections.push(current);
      current = { heading: cleanHeading(m[2]), lines: [] };
      continue;
    }
    current.lines.push(line);
  }
  sections.push(current);
  return sections
    .map((s) => ({ heading: s.heading, content: cleanMdx(s.lines.join("\n")) }))
    .filter((s) => s.content.length > 0);
}

// ---------------------------------------------------------------------------
// Exclusions
//
// Passages that must not be served by search_docs until the docs are updated (docs#16: the
// deployed ConfidentialERC20Wrapper has no observer or disclosure extension), plus the Welcome-page
// sentence about optional disclosure extensions, and the RSA page's onboarding example, which
// reconstructs the AES key without verifying mpc_signatures (the "Onboard a user" page shows the
// verified flow). A listed section
// is dropped whole; a listed sentence is removed verbatim from its section and the rest of the
// section is kept unchanged. Quoted text is never edited. An entry that no longer matches is
// reported and skipped, and the final check below fails the build if observer wording remains.

export const EXCLUSIONS = {
  sections: [
    { page: "ERC-7984 confidential tokens", heading: "Observers and selective disclosure" },
    { page: "RSA encryption scheme", heading: "Example usage - Onboard user" },
  ],
  sentences: [
    {
      page: "Glossary & Concepts",
      heading: "ZK Building Block, Verifiable Privacy & Selective Disclosure",
      sentence:
        "For ERC-7984 tokens, the optional observer extension can give auditors and regulators view-only access: **privacy on YOUR terms**.",
    },
    {
      page: "Welcome",
      heading: "Welcome",
      sentence: "Optional extensions support selective disclosure and view-only access for auditors and regulators.",
    },
  ],
};

/** Observer wording that must not appear anywhere in the built index. */
export const EXCLUDED_TEXT_RE = /observer extension|observers and selective disclosure|give observers|isObserver|totalSupplyObserver/i;

/**
 * Apply EXCLUSIONS to built pages. Returns { pages, applied, missing } without mutating the input.
 * `applied` and `missing` are human-readable descriptions of each entry.
 */
export function applyExclusions(pages, exclusions = EXCLUSIONS) {
  const applied = [];
  const missing = [];
  const out = pages.map((p) => ({ ...p, sections: p.sections.map((s) => ({ ...s })) }));

  for (const ex of exclusions.sections) {
    const label = `section "${ex.page} > ${ex.heading}"`;
    const page = out.find((p) => p.title === ex.page);
    const before = page ? page.sections.length : 0;
    if (page) page.sections = page.sections.filter((s) => s.heading !== ex.heading);
    (page && page.sections.length < before ? applied : missing).push(label);
  }

  for (const ex of exclusions.sentences) {
    const label = `sentence in "${ex.page} > ${ex.heading}"`;
    const section = out.find((p) => p.title === ex.page)?.sections.find((s) => s.heading === ex.heading);
    if (!section || !section.content.includes(ex.sentence)) {
      missing.push(label);
      continue;
    }
    section.content = section.content
      .split(` ${ex.sentence}`).join("")
      .split(ex.sentence).join("")
      .trim();
    if (section.content.length === 0) {
      const page = out.find((p) => p.title === ex.page);
      page.sections = page.sections.filter((s) => s !== section);
    }
    applied.push(label);
  }

  return { pages: out, applied, missing };
}

/** Throw if any section still carries excluded wording. */
export function assertNoExcludedText(pages) {
  for (const p of pages) {
    for (const s of p.sections) {
      const m = EXCLUDED_TEXT_RE.exec(`${s.heading}\n${s.content}`);
      if (m) throw new Error(`Excluded wording "${m[0]}" still present in "${p.title} > ${s.heading}": update EXCLUSIONS`);
    }
  }
}

export function buildDocsIndex(text, generatedAt, { exclusions = EXCLUSIONS, report } = {}) {
  const built = splitPages(text).map((p) => ({
    title: cleanHeading(p.title),
    url: p.url,
    sections: splitSections(cleanHeading(p.title), p.lines),
  }));
  if (built.length === 0) throw new Error("No H1 pages found in llms-full.txt");
  const { pages, applied, missing } = applyExclusions(built, exclusions);
  assertNoExcludedText(pages);
  if (report) report({ applied, missing });
  return { generatedAt, sourceUrl: SOURCE_URL, pages };
}

// ---------------------------------------------------------------------------
// Contract extraction

function assertAddress(addr, where) {
  if (!ADDRESS_RE.test(addr)) throw new Error(`Invalid address ${JSON.stringify(addr)} at ${where}`);
  return addr;
}

function findPage(rawPages, title) {
  const page = rawPages.find((p) => p.title === title);
  if (!page) throw new Error(`Page "${title}" not found in llms-full.txt`);
  return page;
}

/** Parse the "# Contract addresses" page into { [hostTitle]: { environment, proxy, GCHandler, GCACL, GCVerifier } }. */
export function parseHostContracts(lines) {
  const result = {};
  let environment = null;
  let proxy = null;
  let block = null;
  for (const line of lines) {
    const h = /^###\s+(Mainnets|Testnets)\b/.exec(line);
    if (h) {
      environment = h[1] === "Mainnets" ? "mainnet" : "testnet";
      proxy = null;
      continue;
    }
    const p = /proxy `(https:\/\/[^`]+)`/.exec(line);
    if (p && !block) proxy = p[1];
    const open = /^```\w*\s+title="([^"]+)"/.exec(line);
    if (open) {
      block = { title: open[1], environment, proxy, entries: {} };
      continue;
    }
    if (block && /^```\s*$/.test(line)) {
      if (result[block.title]) throw new Error(`Duplicate host contract block "${block.title}"`);
      result[block.title] = { environment: block.environment, proxy: block.proxy, ...block.entries };
      block = null;
      continue;
    }
    if (block) {
      const kv = /^\s*(GCHandler|GCACL|GCVerifier):\s+(\S+)\s*$/.exec(line);
      if (kv) block.entries[kv[1]] = assertAddress(kv[2], `host contracts "${block.title}" ${kv[1]}`);
      else if (line.trim()) throw new Error(`Unexpected line in host contract block "${block.title}": ${line}`);
    }
  }
  return result;
}

function parseTableRow(line) {
  return line
    .trim()
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split("|")
    .map((c) => c.trim());
}

/** Parse the ERC-7984 deployed-address tables into { [ercName]: { chainId, environment, factory, ..., tokens[] } }. */
export function parseErc7984(lines) {
  const result = {};
  let environment = null;
  let chain = null;
  let table = null; // { header: string[], rows: string[][] }

  const flushTable = () => {
    if (!table || !chain) {
      table = null;
      return;
    }
    const header = table.header.map((h) => h.toLowerCase());
    if (header[0] === "contract" && header[1] === "address") {
      for (const [label, addr] of table.rows) {
        const where = `ERC-7984 ${chain.name} "${label}"`;
        if (label === "Factory") chain.factory = assertAddress(addr, where);
        else if (label === "Token implementation") chain.tokenImplementation = assertAddress(addr, where);
        else if (label === "Note pool implementation") chain.notePoolImplementation = assertAddress(addr, where);
        else throw new Error(`Unknown contract row ${where}`);
      }
    } else if (header[0] === "token") {
      const expected = ["token", "token address", "token forwarder", "note pool", "pool forwarder", "underlying"];
      if (header.join("|") !== expected.join("|")) throw new Error(`Unexpected token table header for ${chain.name}: ${table.header.join(" | ")}`);
      for (const row of table.rows) {
        if (row.length !== 6) throw new Error(`Malformed token row for ${chain.name}: ${row.join(" | ")}`);
        const [symbol, token, tokenForwarder, notePool, poolForwarder, underlying] = row;
        const where = `ERC-7984 ${chain.name} ${symbol}`;
        chain.tokens.push({
          symbol,
          token: assertAddress(token, `${where} token`),
          tokenForwarder: assertAddress(tokenForwarder, `${where} tokenForwarder`),
          notePool: assertAddress(notePool, `${where} notePool`),
          poolForwarder: assertAddress(poolForwarder, `${where} poolForwarder`),
          underlying: assertAddress(underlying, `${where} underlying`),
        });
      }
    }
    table = null;
  };

  for (const line of lines) {
    if (line.trim().startsWith("|")) {
      const cells = parseTableRow(line);
      if (!table) table = { header: cells, rows: [] };
      else if (cells.every((c) => /^:?-+:?$/.test(c))) continue;
      else table.rows.push(cells);
      continue;
    }
    flushTable();
    const env = /^###\s+(Mainnets|Testnets)\b/.exec(line);
    if (env) {
      environment = env[1] === "Mainnets" ? "mainnet" : "testnet";
      chain = null;
      continue;
    }
    const ch = /^###\s+(.+?) \(chain ID (\d+)\)/.exec(line);
    if (ch) {
      if (!environment) throw new Error(`Chain heading before Mainnets/Testnets: ${line}`);
      chain = { name: ch[1], chainId: Number(ch[2]), environment, tokens: [] };
      if (result[chain.name]) throw new Error(`Duplicate ERC-7984 chain section "${chain.name}"`);
      result[chain.name] = chain;
      continue;
    }
    if (/^#{1,3}\s/.test(line)) chain = null; // left the deployed addresses area
  }
  flushTable();
  return result;
}

export function buildContracts(text, generatedAt) {
  const rawPages = splitPages(text);
  const hostPage = findPage(rawPages, "Contract addresses");
  const ercPage = findPage(rawPages, "ERC-7984 confidential tokens");
  if (hostPage.url !== CONTRACT_ADDRESSES_URL) throw new Error(`Unexpected contract addresses URL ${hostPage.url}`);
  if (ercPage.url !== ERC7984_URL) throw new Error(`Unexpected ERC-7984 URL ${ercPage.url}`);

  const host = parseHostContracts(hostPage.lines);
  const erc = parseErc7984(ercPage.lines);
  const errors = [];

  const chains = EXPECTED_CHAINS.map((c) => {
    const h = host[c.hostTitle];
    const e = erc[c.ercName];
    const expectedProxy = c.environment === "mainnet" ? MAINNET_PROXY : TESTNET_PROXY;
    if (!h) errors.push(`${c.name}: host contracts block "${c.hostTitle}" missing`);
    else {
      for (const k of ["GCHandler", "GCACL", "GCVerifier"]) if (!h[k]) errors.push(`${c.name}: host contract ${k} missing`);
      if (h.environment !== c.environment) errors.push(`${c.name}: host contracts listed under ${h.environment}, expected ${c.environment}`);
      if (h.proxy !== expectedProxy) errors.push(`${c.name}: proxy ${h.proxy} does not match expected ${expectedProxy}`);
    }
    if (!e) errors.push(`${c.name}: ERC-7984 section "${c.ercName} (chain ID ${c.chainId})" missing`);
    else {
      if (e.chainId !== c.chainId) errors.push(`${c.name}: ERC-7984 chain ID ${e.chainId}, expected ${c.chainId}`);
      if (e.environment !== c.environment) errors.push(`${c.name}: ERC-7984 section under ${e.environment}, expected ${c.environment}`);
      for (const k of ["factory", "tokenImplementation", "notePoolImplementation"]) if (!e[k]) errors.push(`${c.name}: ERC-7984 ${k} missing`);
      if (e.tokens.length === 0) errors.push(`${c.name}: no ERC-7984 token entries`);
    }
    return {
      key: c.key,
      name: c.name,
      chainId: c.chainId,
      environment: c.environment,
      proxy: expectedProxy,
      aliases: c.aliases,
      docsLabels: { contractAddresses: c.hostTitle, erc7984: c.ercName },
      hostContracts: h ? { GCHandler: h.GCHandler, GCACL: h.GCACL, GCVerifier: h.GCVerifier } : null,
      erc7984: e
        ? {
            factory: e.factory,
            tokenImplementation: e.tokenImplementation,
            notePoolImplementation: e.notePoolImplementation,
            tokens: e.tokens,
          }
        : null,
    };
  });

  // Anything in the docs this script does not know about is a signal to update EXPECTED_CHAINS.
  const knownHost = new Set(EXPECTED_CHAINS.map((c) => c.hostTitle));
  const knownErc = new Set(EXPECTED_CHAINS.map((c) => c.ercName));
  for (const t of Object.keys(host)) if (!knownHost.has(t)) errors.push(`Unknown host contracts block "${t}" in docs: update EXPECTED_CHAINS`);
  for (const t of Object.keys(erc)) if (!knownErc.has(t)) errors.push(`Unknown ERC-7984 chain "${t}" in docs: update EXPECTED_CHAINS`);

  // Final sweep: every address anywhere in the output must be well formed.
  const walk = (v, p) => {
    if (typeof v === "string" && v.startsWith("0x") && !ADDRESS_RE.test(v)) errors.push(`Malformed address at ${p}: ${v}`);
    else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) walk(x, `${p}.${k}`);
  };
  walk(chains, "chains");

  if (errors.length) throw new Error(`Contract extraction failed:\n  - ${errors.join("\n  - ")}`);

  return {
    generatedAt,
    sourceUrl: SOURCE_URL,
    sources: { contractAddresses: CONTRACT_ADDRESSES_URL, erc7984: ERC7984_URL },
    environments: {
      mainnet: { proxy: MAINNET_PROXY },
      testnet: { proxy: TESTNET_PROXY },
    },
    chains,
  };
}

// ---------------------------------------------------------------------------

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const here = path.dirname(fileURLToPath(import.meta.url));
  const outDir = args.out ? path.resolve(args.out) : path.resolve(here, "..", "data");
  const text = await loadSource(args.file);
  const generatedAt = args.generatedAt ?? new Date().toISOString();

  let exclusionReport = { applied: [], missing: [] };
  const docsIndex = buildDocsIndex(text, generatedAt, { report: (r) => (exclusionReport = r) });
  const contracts = buildContracts(text, generatedAt);

  await mkdir(outDir, { recursive: true });
  await writeFile(path.join(outDir, "docs-index.json"), JSON.stringify(docsIndex, null, 2) + "\n");
  await writeFile(path.join(outDir, "contracts.json"), JSON.stringify(contracts, null, 2) + "\n");

  const sectionCount = docsIndex.pages.reduce((n, p) => n + p.sections.length, 0);
  const tokenCount = contracts.chains.reduce((n, c) => n + c.erc7984.tokens.length, 0);
  console.log(`Source: ${args.file ? path.resolve(args.file) : SOURCE_URL}`);
  console.log(`docs-index.json: ${docsIndex.pages.length} pages, ${sectionCount} sections`);
  console.log(`contracts.json: ${contracts.chains.length} chains, ${tokenCount} ERC-7984 tokens`);
  for (const e of exclusionReport.applied) console.log(`  excluded ${e}`);
  for (const e of exclusionReport.missing) console.log(`  exclusion not found (already removed from the docs?): ${e}`);
  for (const c of contracts.chains) {
    console.log(`  ${c.environment.padEnd(7)} ${String(c.chainId).padEnd(9)} ${c.name.padEnd(18)} tokens: ${c.erc7984.tokens.map((t) => t.symbol).join(", ")}`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
