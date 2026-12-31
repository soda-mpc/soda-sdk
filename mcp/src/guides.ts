import type { ChainEntry } from "./data.js";
import { FACTS, URLS } from "./facts.js";

export type WrapMethod = "approve_and_wrap" | "wrap_with_permit" | "unwrap" | "all";
export type TransferLanguage = "typescript" | "python" | "solidity" | "all";

const fence = (lang: string, code: string) => `\`\`\`${lang}\n${code.trim()}\n\`\`\``;

// ---------------------------------------------------------------------------
// how_to_wrap

const WRAPPER_ABI_TS = `const WRAPPER_ABI = [
  "function underlying() view returns (address)",
  "function rate() view returns (uint256)",
  "function decimals() view returns (uint8)",
  "function wrap(address to, uint256 amount) returns (bytes32)",
  "function wrapWithPermit(address to, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) returns (bytes32)",
  "function confidentialBalanceOf(address account) view returns (bytes32)",
  "function unwrap(address from, address to, bytes32 amount) returns (bytes32)",
  "function unwrap(address from, address to, bytes32 amount, bytes data) returns (bytes32)",
  "function claimUnwrapped(bytes32 unwrapRequestId)",
  "event UnwrapRequested(address indexed receiver, bytes32 indexed unwrapRequestId, bytes32 amount)",
];`;

function chainSection(chain: ChainEntry): string {
  const rows = chain.erc7984.tokens.map(
    (t) => `| ${t.symbol} | ${t.token} | ${t.underlying} |`,
  );
  return [
    `## Addresses on ${chain.name} (chain ID ${chain.chainId}, ${chain.environment})`,
    "",
    "Use the token address as WRAPPER in the snippets below. The token contract is the wrapper.",
    "",
    "| Underlying | Confidential token (wrapper) | Underlying ERC-20 |",
    "| --- | --- | --- |",
    ...rows,
    "",
    `Factory: ${chain.erc7984.factory}`,
    `Bubble HTTP proxy for this environment: ${chain.proxy}`,
    `Source: ${URLS.erc7984}`,
  ].join("\n");
}

const APPROVE_AND_WRAP = () =>
  [
    "## Method 1: approve + wrap(to, amount)",
    "",
    "1. Check `rate()`: it is always 1, so the amount you wrap is the amount minted.",
    "2. Call `approve(wrapper, amount)` on the underlying ERC-20.",
    "3. Call `wrap(to, amount)` on the confidential token. It pulls `amount` of the underlying from the caller and mints the same confidential amount to `to`.",
    "",
    "Visibility: the approve and the wrap amount are public, because the underlying ERC-20 moves in the clear.",
    "",
    "ethers.js v6:",
    fence(
      "ts",
      `
import { Contract, JsonRpcProvider, Wallet, parseUnits } from "ethers";

${WRAPPER_ABI_TS}
const ERC20_ABI = [
  "function approve(address spender, uint256 amount) returns (bool)",
  "function decimals() view returns (uint8)",
];

const signer = new Wallet(process.env.PRIVATE_KEY!, new JsonRpcProvider(process.env.RPC_URL));
const wrapper = new Contract(WRAPPER, WRAPPER_ABI, signer);
const underlying = new Contract(await wrapper.underlying(), ERC20_ABI, signer);

if ((await wrapper.rate()) !== 1n) throw new Error("unexpected rate");
const amount = parseUnits("100", await underlying.decimals()); // same decimals as the confidential token

await (await underlying.approve(WRAPPER, amount)).wait();
await (await wrapper.wrap(signer.address, amount)).wait();
`,
    ),
    "",
    "Solidity (a contract that wraps tokens it already holds):",
    fence(
      "solidity",
      `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface IConfidentialERC20Wrapper {
    function underlying() external view returns (address);
    function rate() external view returns (uint256);
    function wrap(address to, uint256 amount) external returns (bytes32);
}

contract WrapExample {
    using SafeERC20 for IERC20;

    address public immutable owner;
    IConfidentialERC20Wrapper public immutable wrapper;
    IERC20 public immutable token;

    constructor(IConfidentialERC20Wrapper wrapper_) {
        owner = msg.sender;
        wrapper = wrapper_;
        token = IERC20(wrapper_.underlying());
    }

    // Only the owner may wrap this contract's tokens, and only through the wrapper fixed at deployment.
    function wrapFor(address to, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        token.forceApprove(address(wrapper), amount);
        wrapper.wrap(to, amount);
        token.forceApprove(address(wrapper), 0);
    }
}
`,
    ),
  ].join("\n");

const WRAP_WITH_PERMIT = () =>
  [
    "## Method 2: single transaction with wrapWithPermit(to, amount, deadline, v, r, s)",
    "",
    "Available when the underlying token supports EIP-2612 permits. The user signs a permit off-chain, so no separate approve transaction is needed.",
    "",
    "1. Read the underlying token's EIP-712 domain (name, version, chain ID, address) and the owner's `nonces(owner)`.",
    "2. Sign an EIP-2612 `Permit` with spender = the confidential token (wrapper) and value = amount.",
    "3. Call `wrapWithPermit(to, amount, deadline, v, r, s)` on the wrapper.",
    "",
    "Visibility: the wrapped amount is public, because the underlying ERC-20 moves in the clear.",
    "",
    "ethers.js v6:",
    fence(
      "ts",
      `
import { Contract, JsonRpcProvider, Signature, Wallet, parseUnits } from "ethers";

const PERMIT_ABI = [
  "function name() view returns (string)",
  "function decimals() view returns (uint8)",
  "function nonces(address owner) view returns (uint256)",
  "function eip712Domain() view returns (bytes1, string name, string version, uint256 chainId, address verifyingContract, bytes32, uint256[])",
];

const provider = new JsonRpcProvider(process.env.RPC_URL);
const signer = new Wallet(process.env.PRIVATE_KEY!, provider);
const wrapper = new Contract(WRAPPER, WRAPPER_ABI, signer); // WRAPPER_ABI from method 1
const underlyingAddress = await wrapper.underlying();
const underlying = new Contract(underlyingAddress, PERMIT_ABI, provider);

const amount = parseUnits("100", await underlying.decimals());
const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
const { chainId } = await provider.getNetwork();

// The permit domain version differs between tokens. Read it from eip712Domain() when the
// token implements EIP-5267, otherwise use the version the token documents.
let version = "1";
try { version = (await underlying.eip712Domain()).version; } catch { /* token has no EIP-5267 */ }

const domain = { name: await underlying.name(), version, chainId, verifyingContract: underlyingAddress };
const types = {
  Permit: [
    { name: "owner", type: "address" },
    { name: "spender", type: "address" },
    { name: "value", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
};
const message = { owner: signer.address, spender: WRAPPER, value: amount, nonce: await underlying.nonces(signer.address), deadline };
const sig = Signature.from(await signer.signTypedData(domain, types, message));

await (await wrapper.wrapWithPermit(signer.address, amount, deadline, sig.v, sig.r, sig.s)).wait();
`,
    ),
    "",
    "Gasless option: each token has a trusted forwarder (ERC-2771). With wrapWithPermit, a relayer can submit the wrap for a user who signed an EIP-712 authorization, so the user does not need the chain's gas token. See list_confidential_tokens for each token's forwarder address.",
  ].join("\n");

const UNWRAP = () =>
  [
    "## Method 3: unwrap(from, to, amount), finalizeUnwrap and claimUnwrapped",
    "",
    "1. Call `unwrap(from, to, amount)` on the confidential token. It burns the confidential amount from `from` and requests payment of the underlying to `to`. The caller must be `from` or an operator of `from`.",
    "   - `amount` is a bytes32 handle the caller holds ACL rights on, for example the handle from `confidentialBalanceOf(from)` to unwrap the whole balance.",
    "   - To unwrap a specific amount, use the overload `unwrap(from, to, amount, data)` with an encrypted input: `data = abi.encode(itUint256)` and `amount = keccak256(data)`, or, validated off-chain, `amount` = the handle Bubble returned for the calling account and this token and `data = abi.encode(bytes[])` with the evaluators' signatures (see how_to_transfer for building `itUint256`).",
    "   - The call returns an `unwrapRequestId` and emits `UnwrapRequested(receiver, unwrapRequestId, amount)`.",
    "2. The MPC network decrypts the burnt amount and calls back `finalizeUnwrap(requestId, outputs, signatures)`. The callback pays the decrypted amount of the underlying to `to`, or holds it safely if the payout cannot be made at that time (for example while paused or while an account is blocked).",
    "3. If the payout was held (event `UnwrapParked`), anyone can call `claimUnwrapped(unwrapRequestId)` later. Funds only go to the recipient recorded at unwrap time.",
    "",
    "Visibility: the unwrapped amount is public once it is paid out, because the underlying ERC-20 moves in the clear.",
    "",
    "ethers.js v6:",
    fence(
      "ts",
      `
const wrapper = new Contract(WRAPPER, WRAPPER_ABI, signer); // WRAPPER_ABI from method 1

// Unwrap the whole confidential balance: pass the balance handle (the caller holds rights on it).
const handle = await wrapper.confidentialBalanceOf(signer.address);
const tx = await wrapper["unwrap(address,address,bytes32)"](signer.address, signer.address, handle);
const receipt = await tx.wait();

const requested = receipt.logs
  .map((log) => { try { return wrapper.interface.parseLog(log); } catch { return null; } })
  .find((e) => e?.name === "UnwrapRequested");
const unwrapRequestId = requested?.args.unwrapRequestId;

// The network settles the request with finalizeUnwrap. If the payout was held instead
// (UnwrapParked event), anyone may release it to the recorded recipient later:
// await (await wrapper.claimUnwrapped(unwrapRequestId)).wait();
`,
    ),
  ].join("\n");

export function howToWrap(method: WrapMethod = "all", chain?: ChainEntry): string {
  const parts: string[] = [
    "# Wrapping and unwrapping Soda ERC-7984 confidential tokens",
    "",
    "Every Soda ERC-7984 token is a wrapper around one ERC-20. Wrapping turns the public ERC-20 into its confidential twin; unwrapping turns it back.",
    "",
    "Key facts:",
    `- ${FACTS.oneToOne}`,
    `- ${FACTS.wrapVisible}`,
    `- ${FACTS.afterWrap}`,
    `- ${FACTS.handles}`,
    `- ${FACTS.unsupportedUnderlying}`,
    "- Wrapping also works with ERC-1363 `transferAndCall` to the wrapper (onTransferReceived hook).",
    "",
  ];
  if (chain) parts.push(chainSection(chain), "");
  if (method === "approve_and_wrap" || method === "all") parts.push(APPROVE_AND_WRAP(), "");
  if (method === "wrap_with_permit" || method === "all") parts.push(WRAP_WITH_PERMIT(), "");
  if (method === "unwrap" || method === "all") parts.push(UNWRAP(), "");
  parts.push(
    "Sources:",
    `- ${URLS.erc7984}`,
    `- ${URLS.contractAddresses}`,
    `- ${URLS.tokenSource} (token source code)`,
  );
  return parts.join("\n");
}

// ---------------------------------------------------------------------------
// how_to_transfer

const PREPARE_IT256_SIGNATURE = `// soda-bubble-sdk, ts/crypto.ts
export function prepareIT256(
  plaintext: bigint,
  userAesKey: Buffer,
  userAddress: Buffer,
): { userAddress: Buffer; ciphertext: { ciphertextHigh: bigint; ciphertextLow: bigint } }

export function reconstructUserKey(privateKey: Buffer, encryptedKeyShare0: string, encryptedKeyShare1: string): Buffer`;

const TS_ONBOARD = `
// Step 1: onboard once per environment and keep the AES key (hex) locally.
// Condensed from ${URLS.onboard}
import { generateRSAKeyPair, reconstructUserKey, buildOnboardUserTypedData, signEIP712, verifySignatures } from "soda-bubble-sdk";
import { Contract, JsonRpcProvider, Wallet, getBytes } from "ethers";

const PROXY_URL = "https://proxy.bubble.sodalabs.xyz"; // testnet: https://proxy.testnet.bubble.sodalabs.xyz
const GC_VERIFIER = process.env.GC_VERIFIER!; // GCVerifier of this chain, see get_contract_addresses
const wallet = new Wallet(process.env.PRIVATE_KEY!);

const { publicKey, privateKey } = await generateRSAKeyPair();
const typedData = buildOnboardUserTypedData(Buffer.from(publicKey), getBytes(wallet.address), 0);
const userSignature = await signEIP712(typedData, getBytes(process.env.PRIVATE_KEY!));

const res = await fetch(\`\${PROXY_URL}/onboard\`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    rsa_public_key: Buffer.from(publicKey).toString("base64"),
    user_signature: Buffer.from(userSignature).toString("base64"),
    address: wallet.address,
  }),
});
if (!res.ok) throw new Error(await res.text());
const { rsa_ciphertexts, mpc_signatures } = await res.json();
const ct = Buffer.from(rsa_ciphertexts, "base64");

// Verify the evaluators' signatures with the chain's GCVerifier before using the shares.
const verifier = new Contract(GC_VERIFIER, [
  "function getSigners() view returns (address[])",
  "function getN() view returns (uint256)",
  "function getT() view returns (uint256)",
], new JsonRpcProvider(process.env.RPC_URL));
const sigs = (mpc_signatures ?? []).map((s: string) => Buffer.from(s, "base64"));
if (!verifySignatures(ct, sigs, [...(await verifier.getSigners())], Number(await verifier.getN()), Number(await verifier.getT()))) {
  throw new Error("onboard response failed signature verification");
}

// Two RSA-encrypted shares, combined locally into the user's standard AES key.
const aesKey = reconstructUserKey(privateKey, ct.subarray(0, 256).toString("hex"), ct.subarray(256).toString("hex"));
`;

const TS_TRANSFER = `
// Steps 2 and 3: encrypt the amount and call confidentialTransfer(to, amount, data).
import { prepareIT256 } from "soda-bubble-sdk";
import { AbiCoder, Contract, JsonRpcProvider, Wallet, getBytes, keccak256, parseUnits } from "ethers";

const IT_UINT256 = "tuple(address userAddress, tuple(uint256 ciphertextHigh, uint256 ciphertextLow) ciphertext)";
const TOKEN_ABI = [
  "function decimals() view returns (uint8)",
  "function confidentialTransfer(address to, bytes32 amount, bytes data) returns (bytes32)",
  "function confidentialBalanceOf(address account) view returns (bytes32)",
];

const signer = new Wallet(process.env.PRIVATE_KEY!, new JsonRpcProvider(process.env.RPC_URL));
const token = new Contract(TOKEN, TOKEN_ABI, signer);
const value = parseUnits("25", await token.decimals());

const { ciphertext } = prepareIT256(
  value,
  Buffer.from(process.env.USER_AES_KEY!, "hex"),  // standard AES key from onboarding
  Buffer.from(getBytes(signer.address)),          // sender
);

// Soda's ERC-7984 tokens accept the on-chain form: data = abi.encode(itUint256), amount = keccak256(data).
// The itUint256 owner (userAddress) must be the account that calls the token.
// They also accept an amount validated off-chain: amount = the returned handle, data = abi.encode(bytes[]) with the evaluators' signatures.
const data = AbiCoder.defaultAbiCoder().encode([IT_UINT256], [{
  userAddress: signer.address,
  ciphertext: { ciphertextHigh: ciphertext.ciphertextHigh, ciphertextLow: ciphertext.ciphertextLow },
}]);
const amount = keccak256(data);

await (await token["confidentialTransfer(address,bytes32,bytes)"](RECIPIENT, amount, data)).wait();
`;

const TS_READ = `
// Step 4: read the balance handle and decrypt it through the Bubble HTTP API (/encrypt-to-user).
// Condensed from ${URLS.encryptToUser}
// Self-contained: this module declares everything it uses, so run it as its own file.
import { decrypt, buildEncryptToUserTypedData, buildEncryptToUserResultTypedData, eip712SignedMessage,
         signEIP712, verifySignatures } from "soda-bubble-sdk";
import { Contract, JsonRpcProvider, Wallet, getBytes } from "ethers";

const PROXY_URL = "https://proxy.bubble.sodalabs.xyz"; // testnet: https://proxy.testnet.bubble.sodalabs.xyz
const GC_VERIFIER = process.env.GC_VERIFIER!; // GCVerifier of this chain, see get_contract_addresses
const TOKEN = process.env.TOKEN!; // confidential token address, see list_confidential_tokens

const signer = new Wallet(process.env.PRIVATE_KEY!, new JsonRpcProvider(process.env.RPC_URL));
const token = new Contract(TOKEN, ["function confidentialBalanceOf(address account) view returns (bytes32)"], signer);
const verifier = new Contract(GC_VERIFIER, ["function getSigners() view returns (address[])", "function getN() view returns (uint256)", "function getT() view returns (uint256)"], new JsonRpcProvider(process.env.RPC_URL));

const handle: string = await token.confidentialBalanceOf(signer.address); // bytes32 handle, not the value
const handleBytes = Buffer.from(getBytes(handle));
const chainId = Number((await signer.provider!.getNetwork()).chainId);

const reqSig = await signEIP712(buildEncryptToUserTypedData([handleBytes], null, chainId), getBytes(process.env.PRIVATE_KEY!));
const res = await fetch(\`\${PROXY_URL}/encrypt-to-user\`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    handle: handleBytes.toString("base64"),
    chain_id: chainId,
    sender: signer.address,
    user_signature: Buffer.from(reqSig).toString("base64"),
  }),
});
if (!res.ok) throw new Error(await res.text()); // 403: no ACL rights on the handle
const { output, mpc_signatures } = await res.json();
const encrypted = Buffer.from(output, "base64");

// Verify mpc_signatures against the chain's GCVerifier before trusting the output.
const signers = [...(await verifier.getSigners())];
const N = Number(await verifier.getN());
const T = Number(await verifier.getT());
const result = buildEncryptToUserResultTypedData([handleBytes], Buffer.from(signer.address.slice(2), "hex"), [encrypted], chainId);
const sigs = (mpc_signatures ?? []).map((s: string) => Buffer.from(s, "base64"));
if (!verifySignatures(eip712SignedMessage(result), sigs, signers, N, T)) throw new Error("signature check failed");

const key = new Uint8Array(Buffer.from(process.env.USER_AES_KEY!, "hex"));
const plain = encrypted.length === 64
  ? decrypt(key, encrypted.subarray(16, 32), encrypted.subarray(0, 16), encrypted.subarray(48, 64), encrypted.subarray(32, 48))
  : decrypt(key, encrypted.subarray(16, 32), encrypted.subarray(0, 16));
const balance = [...plain].reduce((a, b) => (a << 8n) | BigInt(b), 0n);
`;

const PY_TRANSFER = `
# Python: soda-bubble-sdk (soda-sdk branch bubble, python/soda_python_sdk/crypto.py)
#   prepare_IT_256(plaintext, user_aes_key, sender)
#   recover_user_key(private_key_bytes, encrypted_key_share0, encrypted_key_share1)
# Onboarding and reading balances follow the Python examples at:
#   ${URLS.onboard}
#   ${URLS.encryptToUser}
import os
from eth_abi import encode
from eth_account import Account
from web3 import Web3
from soda_python_sdk.crypto import prepare_IT_256

w3 = Web3(Web3.HTTPProvider(os.environ["RPC_URL"]))
account = Account.from_key(os.environ["PRIVATE_KEY"])
user_aes_key = bytes.fromhex(os.environ["USER_AES_KEY"])  # standard AES key from onboarding

token = w3.eth.contract(address=TOKEN, abi=[
    {"type": "function", "name": "decimals", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "uint8"}]},
    {"type": "function", "name": "confidentialTransfer", "stateMutability": "nonpayable",
     "inputs": [{"name": "to", "type": "address"}, {"name": "amount", "type": "bytes32"}, {"name": "data", "type": "bytes"}],
     "outputs": [{"type": "bytes32"}]},
    {"type": "function", "name": "confidentialBalanceOf", "stateMutability": "view",
     "inputs": [{"name": "account", "type": "address"}], "outputs": [{"type": "bytes32"}]},
])

# Step 2: encrypt the amount (returns (sender, (ciphertext_high, ciphertext_low))).
# 25 tokens in the token's own decimals (6 for USDC, 8 for WBTC, 18 for WETH).
amount_units = 25 * 10 ** token.functions.decimals().call()
_, (ct_high, ct_low) = prepare_IT_256(
    amount_units,
    user_aes_key, account.address,
)

# Step 3: data = abi.encode(itUint256), amount = keccak256(data)
data = encode(["(address,(uint256,uint256))"], [(account.address, (ct_high, ct_low))])
amount = Web3.keccak(data)
tx = token.functions.confidentialTransfer(RECIPIENT, amount, data).build_transaction({
    "from": account.address, "nonce": w3.eth.get_transaction_count(account.address),
})
signed = account.sign_transaction(tx)
w3.eth.send_raw_transaction(signed.raw_transaction)

# Step 4: the balance is a handle; decrypt it through POST /encrypt-to-user with your AES key.
handle = token.functions.confidentialBalanceOf(account.address).call()
`;

const SOL_TRANSFER = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Interface of Soda's ERC-7984 tokens (see ${URLS.tokenSource}).
interface IERC7984 {
    function confidentialBalanceOf(address account) external view returns (bytes32);
    function confidentialTransfer(address to, bytes32 amount) external returns (bytes32);
    function confidentialTransfer(address to, bytes32 amount, bytes calldata data) external returns (bytes32);
    function confidentialTransferFrom(address from, address to, bytes32 amount) external returns (bytes32);
    function confidentialTransferFrom(address from, address to, bytes32 amount, bytes calldata data) external returns (bytes32);
    function confidentialTransferAndCall(address to, bytes32 amount, bytes calldata callData) external returns (bytes32);
    function confidentialTransferAndCall(address to, bytes32 amount, bytes calldata data, bytes calldata callData) external returns (bytes32);
    function setOperator(address operator, uint48 until) external;
    function isOperator(address holder, address spender) external view returns (bool);
}

// itUint256 as defined in MpcCore.sol (@sodalabs/bubble-core-contracts):
//   struct ctUint256 { ctUint128 ciphertextHigh; ctUint128 ciphertextLow; }
//   struct itUint256 { address userAddress; ctUint256 ciphertext; }
//
// Encrypted input, on-chain form:  data = abi.encode(itUint256), amount = keccak256(data).
// The itUint256 owner must be the account that calls the token.
// Off-chain form:  amount = the handle Bubble returned for the calling account and this token, data = abi.encode(bytes[]) with the evaluators' signatures.
//
// A contract that holds rights on a handle (for example a handle it received) can pass it
// with the two-argument overload and empty data. A function that forwards such a handle must
// check its caller: the contract's balance handle is public, so otherwise anyone could move the balance.
contract Payer {
    address public immutable owner;
    IERC7984 public immutable token;

    constructor(IERC7984 token_) {
        owner = msg.sender;
        token = token_;
    }

    function pay(address to, bytes32 handle) external {
        require(msg.sender == owner, "not owner");
        token.confidentialTransfer(to, handle);
    }
}

// Operators replace ERC-20 allowances: the holder calls setOperator(operator, until),
// then the operator can call confidentialTransferFrom / confidentialTransferFromAndCall.
`;

export function howToTransfer(language: TransferLanguage = "all"): string {
  const parts: string[] = [
    "# Confidential transfers with Soda ERC-7984 tokens",
    "",
    "Privacy facts:",
    `- ${FACTS.amountsHidden}`,
    `- ${FACTS.handles}`,
    `- ${FACTS.technology}`,
    `- ${FACTS.wrapVisible}`,
    "- In a confidential transfer, the amount never appears in calldata, storage or events.",
    "",
    "## Step 1: onboard the user through the Bubble HTTP API",
    "",
    `- Mainnet proxy: https://proxy.bubble.sodalabs.xyz (testnet: https://proxy.testnet.bubble.sodalabs.xyz).`,
    "- `POST /onboard` with an RSA public key, the user's address and an EIP-712 signature over both.",
    "- The response carries `rsa_ciphertexts` (two key shares, each RSA-encrypted) and `mpc_signatures`. Verify the signatures against the chain's `GCVerifier` (`getSigners()`, `getN()`, `getT()`), then combine the shares locally with `reconstructUserKey` (TypeScript) or `recover_user_key` (Python).",
    `- ${FACTS.userKey}`,
    `- ${FACTS.environments}`,
    "",
    "## Step 2: encrypt the amount",
    "",
    "- TypeScript: `prepareIT256(plaintext, userAesKey, userAddress)` from `soda-bubble-sdk`. Python: `prepare_IT_256(plaintext, user_aes_key, sender)`.",
    "- The value is encrypted with the sender's standard AES key on the user's device before anything is sent.",
    "",
    "Exact TypeScript signatures in soda-bubble-sdk (soda-sdk branch `bubble`):",
    fence("ts", PREPARE_IT256_SIGNATURE),
    "",
    "## Step 3: call the token",
    "",
    "- `confidentialTransfer(to, amount, data)`, or `confidentialTransferFrom(from, to, amount, data)` for operators, or `confidentialTransferAndCall(to, amount, data, callData)` to notify a receiving contract.",
    "- For an encrypted input, either: `data = abi.encode(itUint256)` and `amount = keccak256(data)` (by default, the itUint256 owner must be the calling account), or, validated off-chain, `amount` = the handle Bubble returned for the calling account and this token and `data = abi.encode(bytes[])` with the evaluators' signatures. The off-chain form lets a smart account such as a Safe spend confidential tokens.",
    "- A handle the caller already holds ACL rights on (such as a balance handle) can be passed with the overloads without `data`.",
    "",
    "## Step 4: read and decrypt balances",
    "",
    "- `confidentialBalanceOf(account)` returns an on-chain handle (bytes32), not the balance. " + FACTS.handles,
    "- Decrypt through the Bubble HTTP API: `POST /encrypt-to-user` (the EncryptToUser call) with the handle, chain ID, sender and an EIP-712 signature. The response is encrypted to the standard AES key of the account that signed the request, so when owners read their own balance it is encrypted to the owner's standard AES key.",
    "- Verify `mpc_signatures` in the response against the chain's `GCVerifier` before trusting the value, then decrypt locally with the AES key.",
    "- A value may not be readable the instant a transaction confirms. Retry briefly on `unknown handle` or `computation is pending`.",
    "",
    "## Selective disclosure and auditor access",
    "",
    `- ${FACTS.auditor}`,
    "- The permitted account reads through `POST /encrypt-to-user` with `owner` set to the granting account, and receives the value encrypted to its own AES key.",
    "",
  ];

  if (language === "typescript" || language === "all") {
    parts.push(
      "## TypeScript",
      "",
      "Each TypeScript snippet is a separate ES module: run each as its own file, so their declarations do not clash. In the transfer snippet, TOKEN is the confidential token address (see list_confidential_tokens) and RECIPIENT is the recipient address.",
      "",
      "Onboarding (once per environment):",
      fence("ts", TS_ONBOARD),
      "",
      "Encrypt and transfer:",
      fence("ts", TS_TRANSFER),
      "",
      "Read and decrypt the balance:",
      fence("ts", TS_READ),
      "",
    );
  }
  if (language === "python" || language === "all") {
    parts.push("## Python", "", fence("python", PY_TRANSFER), "");
  }
  if (language === "solidity" || language === "all") {
    parts.push("## Solidity", "", fence("solidity", SOL_TRANSFER), "");
  }

  parts.push(
    "Sources:",
    `- ${URLS.erc7984}`,
    `- ${URLS.onboard}`,
    `- ${URLS.encryptToUser}`,
    `- ${URLS.prepareInputs}`,
    `- ${URLS.putTogether}`,
    `- ${URLS.acl}`,
    `- ${URLS.sdkCrypto}`,
    `- ${URLS.sdkPython}`,
  );
  return parts.join("\n");
}
