# Soda Labs MCP Server

`@sodalabs/mcp-server` is a read-only [Model Context Protocol](https://modelcontextprotocol.io) server for Soda Labs Bubble. It gives AI assistants and IDE agents accurate, citable answers about:

- the Bubble documentation at [docs.sodalabs.xyz](https://docs.sodalabs.xyz) (offline full-text search),
- the chains Bubble supports, with chain IDs and HTTP proxies,
- Bubble host contract addresses (`GCHandler`, `GCACL`, `GCVerifier`),
- Soda's deployed ERC-7984 confidential tokens, factories and implementations,
- step-by-step guides for wrapping, unwrapping and confidential transfers.

Every address is extracted verbatim from the official docs at build time (see [Rebuilding the data](#rebuilding-the-data)); nothing is typed by hand.

## Read-only security model

- **No keys.** The server never asks for, reads or stores private keys, AES keys or mnemonics.
- **No signing.** It does not sign messages or transactions.
- **No write actions.** It cannot send transactions or call any write function. Every tool is annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`.
- **No runtime network calls.** All answers come from two bundled files, `data/docs-index.json` and `data/contracts.json`. The server does not contact RPC nodes, the Bubble proxy or docs.sodalabs.xyz while running.
- **No secrets.** No API keys or environment variables are required.

Code snippets in the guides show how *your* application would onboard users, encrypt amounts and send transactions. The server only returns them as text.

## Privacy facts the tools follow

- ERC-7984 hides transfer amounts and balances; sender and recipient addresses stay visible on-chain.
- Wrap and unwrap amounts are visible on-chain, because they move the public underlying ERC-20 token.
- Encrypted values are held by the MPC network, and the chain stores handles to them.
- Bubble uses one-time FHE via garbled circuits (garbled-circuit MPC) with standard AES encryption.
- A holder can grant an auditor or regulator time-limited view access to their encrypted values, either across all contracts or for one token contract, through the on-chain ACL. Viewing access never gives the right to move funds.

## Tools

| Tool | Parameters | Returns |
| --- | --- | --- |
| `search_docs` | `query` (string, required), `limit` (integer 1-15, default 5) | Matching doc sections: page title, source URL, section heading, relevance score, excerpt of about 400 characters. Each result is labeled "Excerpt from the docs snapshot; the tool notes above take precedence". Two docs passages awaiting a docs update are left out of the snapshot (see `EXCLUSIONS` in `scripts/build-docs-index.mjs`) |
| `list_supported_chains` | `include_testnets` (boolean, default `true`) | The 7 live mainnets (Ethereum, Arbitrum One, Polygon PoS, Avalanche C-Chain, Celo, Robinhood Chain, XDC Network) with chain IDs, environment and proxy `https://proxy.bubble.sodalabs.xyz`; testnets (Ethereum Sepolia, Arbitrum Sepolia) listed separately with proxy `https://proxy.testnet.bubble.sodalabs.xyz` |
| `get_contract_addresses` | `chain` (string, optional: name, alias such as `eth`, `arb`, `matic`, `avax`, `xdc`, `robinhood`, `sepolia`, `arbitrum-sepolia`, or chain ID such as `1`, `42161`) | Host contracts, environment, HTTP proxy, ERC-7984 factory and implementation addresses, a note to use `MpcCore.sol`, source URLs. All chains when `chain` is omitted; an error listing valid chains when it is unknown |
| `list_confidential_tokens` | `chain` (string, optional), `include_testnets` (boolean, default `false`) | ERC-7984 tokens per chain: underlying symbol, token address, token forwarder, note pool, pool forwarder, underlying ERC-20, plus factory and implementations. A testnet named in `chain` is returned even when `include_testnets` is `false` |
| `how_to_wrap` | `method` (`approve_and_wrap`, `wrap_with_permit`, `unwrap`, `all`; default `all`), `chain` (string, optional) | Guide with ethers.js and Solidity snippets: 1:1 rate, `approve` + `wrap`, `wrapWithPermit`, `unwrap` / `finalizeUnwrap` / `claimUnwrapped`, visibility notes. With `chain`, includes that chain's token addresses |
| `how_to_transfer` | `language` (`typescript`, `python`, `solidity`, `all`; default `all`) | Guide: onboarding through the Bubble HTTP API, `prepareIT256(plaintext, userAesKey, userAddress)` / `prepare_IT_256(plaintext, user_aes_key, sender)` from `soda-bubble-sdk`, `confidentialTransfer(to, amount, data)`, reading balances with `confidentialBalanceOf` and `/encrypt-to-user`, ACL view access |

## Install and configure

Requires Node.js 18 or later.

### Local build (available now)

```bash
git clone https://github.com/soda-mpc/soda-sdk.git
cd soda-sdk/mcp
npm install
npm run build
```

The entrypoint is `dist/index.js`. Use its absolute path below.

### Cursor

Add to `.cursor/mcp.json` in your project (or `~/.cursor/mcp.json` for all projects).

Local build:

```json
{
  "mcpServers": {
    "soda": {
      "command": "node",
      "args": ["/path/to/soda-sdk/mcp/dist/index.js"]
    }
  }
}
```

From npm (once `@sodalabs/mcp-server` is published):

```json
{
  "mcpServers": {
    "soda": {
      "command": "npx",
      "args": ["-y", "@sodalabs/mcp-server@0.1.0"]
    }
  }
}
```

### Claude Code

With the CLI, local build:

```bash
claude mcp add soda -- node /path/to/soda-sdk/mcp/dist/index.js
```

With the CLI, from npm (once published):

```bash
claude mcp add soda -- npx -y @sodalabs/mcp-server@0.1.0
```

Or commit a project-scoped `.mcp.json` at the root of your repository:

```json
{
  "mcpServers": {
    "soda": {
      "command": "node",
      "args": ["/path/to/soda-sdk/mcp/dist/index.js"]
    }
  }
}
```

For the npm package, use `"command": "npx"` and `"args": ["-y", "@sodalabs/mcp-server@0.1.0"]`.

## Development

All commands run in `mcp/`.

```bash
npm install                 # install dependencies
npm run build               # compile TypeScript to dist/ (dist/index.js is the binary)
npm test                    # build, then run unit and compliance tests (node:test)
npm run smoke               # build, then start the server over stdio and call every tool
```

### Rebuilding the data

`scripts/build-docs-index.mjs` parses `llms-full.txt` from the docs site and writes:

- `data/docs-index.json`: every page split into sections, with MDX components (`<Callout>`, `<Tabs>`, `<Tab>`, `<Card>`) converted to plain text and anchor suffixes such as `[#mainnets]` removed from headings.
- `data/contracts.json`: host contracts from the *Contract addresses* page and the factory, implementation and token tables from the *ERC-7984 confidential tokens* page.

```bash
npm run build:index                                          # fetch https://docs.sodalabs.xyz/llms-full.txt
node scripts/build-docs-index.mjs --file ./llms-full.txt     # or use a local copy
```

The script fails if any of the 7 mainnets or 2 testnets is missing host contracts or ERC-7984 entries, if a chain ID or proxy does not match, if the docs list a chain the script does not know, or if any address does not match `^0x[a-fA-F0-9]{40}$`. Commit the regenerated files in `data/` so the published package works offline.

### Tests

- `test/tools.test.ts`: search relevance, the exact chain list (and that no other chain is reported as live), address validity for every chain, alias and chain ID resolution, unknown-chain errors, token listings, and every parameter mode of the two guides.
- `test/compliance.test.ts`: scans tool metadata, tool outputs, this README and `server.json` for wording rules (for example: no en or em dashes, no claims outside the documented privacy model, required privacy statements present).
- `scripts/smoke-stdio.mjs`: connects with the MCP SDK `Client` over stdio, checks that all 6 tools are listed with `readOnlyHint: true`, and calls each tool.

## Continuous integration

Recommended GitHub Actions workflow, for example `.github/workflows/mcp.yml` at the repository root:

```yaml
name: mcp-server

on:
  push:
    paths: ["mcp/**", ".github/workflows/mcp.yml"]
  pull_request:
    paths: ["mcp/**", ".github/workflows/mcp.yml"]

jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node: [18, 20, 22]
    defaults:
      run:
        working-directory: mcp
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: ${{ matrix.node }}
          cache: npm
          cache-dependency-path: mcp/package-lock.json
      - run: npm ci
      - run: npm test
      - run: npm run smoke
```

To catch docs changes, add a scheduled job that runs `npm run build:index` and fails if `git diff --exit-code mcp/data/contracts.json` reports a change.

## Registry metadata

`server.json` describes this server for the [MCP Registry](https://github.com/modelcontextprotocol/registry) (`io.github.soda-mpc/soda-mcp`, npm package `@sodalabs/mcp-server`, stdio transport). The `mcpName` field in `package.json` matches it.

## License

MIT. See [LICENSE](../LICENSE).
