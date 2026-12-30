import { loadContracts, type ChainEntry } from "./data.js";
import { MAX_CHAIN_LENGTH, echo } from "./limits.js";

function normalize(s: string): string {
  return s.trim().toLowerCase().replace(/[\s_]+/g, "-");
}

/** All chains, mainnets first, in the order of the official docs. */
export function allChains(): ChainEntry[] {
  return loadContracts().chains;
}

export function mainnets(): ChainEntry[] {
  return allChains().filter((c) => c.environment === "mainnet");
}

export function testnets(): ChainEntry[] {
  return allChains().filter((c) => c.environment === "testnet");
}

/**
 * Resolve a user-supplied chain identifier: canonical name, key, alias ("arb", "eth",
 * "matic", "avax", "xdc", "robinhood", "sepolia", ...), decimal chain ID or 0x-hex chain ID.
 */
export function resolveChain(input: string): ChainEntry | undefined {
  if (input.length > MAX_CHAIN_LENGTH) return undefined;
  const q = normalize(input);
  if (!q) return undefined;
  const chains = allChains();

  let id: number | undefined;
  if (/^\d+$/.test(q)) id = Number(q);
  else if (/^0x[0-9a-f]+$/.test(q)) id = Number.parseInt(q.slice(2), 16);
  if (id !== undefined) return chains.find((c) => c.chainId === id);

  return chains.find(
    (c) =>
      normalize(c.key) === q ||
      normalize(c.name) === q ||
      c.aliases.some((a) => normalize(a) === q),
  );
}

export function validChainList(): string {
  return allChains()
    .map((c) => {
      const aliases = c.aliases.filter((a) => normalize(a) !== normalize(c.name)).slice(0, 4);
      return `- ${c.name} (chain ID ${c.chainId}, ${c.environment})${aliases.length ? `, aliases: ${aliases.join(", ")}` : ""}`;
    })
    .join("\n");
}

export function unknownChainMessage(input: string): string {
  return [
    `Unknown chain "${echo(input)}". Bubble supports only the chains below.`,
    "Pass a chain name, an alias, or a chain ID.",
    "",
    validChainList(),
  ].join("\n");
}
