// Shared, reviewed wording for privacy and protocol facts. Every tool reuses these
// strings so the statements stay identical across outputs, README and tests.

export const DOCS_BASE = "https://docs.sodalabs.xyz";

export const URLS = {
  docsHome: `${DOCS_BASE}/`,
  contractAddresses: `${DOCS_BASE}/developer-guides/contract-addresses`,
  erc7984: `${DOCS_BASE}/developer-guides/erc-7984-confidential-tokens`,
  httpApi: `${DOCS_BASE}/user-interface/http-proxy`,
  onboard: `${DOCS_BASE}/user-interface/http-proxy/onboard-user-example`,
  encryptToUser: `${DOCS_BASE}/user-interface/http-proxy/encrypt-to-user`,
  encryptToUserRpc: `${DOCS_BASE}/user-interface/bubble-user-interactor/encrypt-to-user`,
  prepareInputs: `${DOCS_BASE}/user-interface/user-sdk/prepare-private-inputs`,
  putTogether: `${DOCS_BASE}/user-interface/putting-it-together`,
  acl: `${DOCS_BASE}/developer-guides/types-and-operations/access-control-list`,
  encryptedInputs: `${DOCS_BASE}/developer-guides/types-and-operations/encrypted-inputs`,
  sdkRepo: "https://github.com/soda-mpc/soda-sdk",
  sdkCrypto: "https://github.com/soda-mpc/soda-sdk/blob/bubble/ts/crypto.ts",
  sdkPython: "https://github.com/soda-mpc/soda-sdk/blob/bubble/python/soda_python_sdk/crypto.py",
  tokenSource: "https://github.com/soda-mpc/confidential-tokens",
} as const;

export const MAINNET_PROXY = "https://proxy.bubble.sodalabs.xyz";
export const TESTNET_PROXY = "https://proxy.testnet.bubble.sodalabs.xyz";

export const FACTS = {
  amountsHidden:
    "ERC-7984 hides transfer amounts and balances; sender and recipient addresses stay visible on-chain.",
  wrapVisible:
    "Wrap and unwrap amounts are visible on-chain, because they move the public underlying ERC-20 token.",
  afterWrap:
    "After wrapping, confidential transfers hide transfer amounts and balances, while sender and recipient addresses stay visible.",
  handles: "Encrypted values are held by the MPC network, and the chain stores handles to them.",
  auditor:
    "A holder can grant an auditor or regulator time-limited view access to their encrypted values, either across all contracts or for one token contract, through the on-chain ACL. Viewing access never gives the right to move funds.",
  technology: "Bubble uses one-time FHE via garbled circuits (garbled-circuit MPC) with standard AES encryption.",
  userKey:
    "Each user has a standard AES key, reconstructed locally from two RSA-encrypted shares returned by onboarding. The key never leaves the user's machine.",
  environments:
    "Bubble runs two separate environments (mainnet and testnet), each with its own HTTP proxy. A user is onboarded in each environment separately and has a different AES key in each.",
  oneToOne: "The wrapper is exactly 1:1: rate() == 1, one underlying unit is one confidential unit, with the same decimals.",
  unsupportedUnderlying: "Fee-on-transfer and rebasing underlying tokens are not supported.",
  mpcCore:
    "Do not import or call GCHandler, GCACL or GCVerifier directly in application contracts. Import MpcCore.sol from @sodalabs/bubble-core-contracts; it routes calls to each chain's host contracts.",
  readOnly:
    "This server is read-only: it holds no keys, signs nothing, sends no transactions and makes no network calls. Data comes from a bundled snapshot of docs.sodalabs.xyz.",
} as const;

export const PRIVACY_NOTES: string[] = [FACTS.amountsHidden, FACTS.wrapVisible, FACTS.handles];
