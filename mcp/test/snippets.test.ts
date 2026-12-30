// Checks that the how_to_transfer code snippets are copy-paste correct: the TypeScript modules
// are type-checked in memory (external packages are left unresolved, so their imports are `any`),
// and the Python snippet is parsed and checked for the Bubble SDK call shape.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { howToTransferTool } from "../src/tools.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(here, "..", ".."); // dist/test -> mcp/

const fenced = (text: string, lang: string) =>
  [...text.matchAll(new RegExp("```" + lang + "\\n([\\s\\S]*?)\\n```", "g"))].map((m) => m[1]!);

const tsBlocks = fenced(howToTransferTool({ language: "typescript" }).text, "ts");
const [SIGNATURE, ONBOARD, TRANSFER, READ] = tsBlocks as [string, string, string, string];
const PYTHON = fenced(howToTransferTool({ language: "python" }).text, "python")[0]!;

const UNRESOLVED_MODULE = 2307; // "Cannot find module": soda-bubble-sdk and ethers are not installed here

/** Type-check one snippet as its own ES module and return the diagnostics as "code: message". */
function diagnose(code: string): string[] {
  const fileName = path.join(pkgRoot, "__snippet__.ts");
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    lib: ["lib.es2022.d.ts", "lib.dom.d.ts"],
    types: ["node"],
    typeRoots: [path.join(pkgRoot, "node_modules", "@types")],
    strict: false,
    noEmit: true,
    skipLibCheck: true,
  };
  const host = ts.createCompilerHost(options);
  const getSourceFile = host.getSourceFile.bind(host);
  const fileExists = host.fileExists.bind(host);
  const readFile = host.readFile.bind(host);
  host.getSourceFile = (name, lang, ...rest) =>
    name === fileName ? ts.createSourceFile(name, code, lang) : getSourceFile(name, lang, ...rest);
  host.fileExists = (name) => name === fileName || fileExists(name);
  host.readFile = (name) => (name === fileName ? code : readFile(name));
  const program = ts.createProgram([fileName], options, host);
  const file = program.getSourceFile(fileName)!;
  return [...program.getSyntacticDiagnostics(file), ...program.getSemanticDiagnostics(file)]
    .filter((d) => d.code !== UNRESOLVED_MODULE)
    .map((d) => `${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`);
}

describe("how_to_transfer TypeScript snippets", () => {
  test("four TypeScript blocks: signature, onboarding, transfer, read", () => {
    assert.equal(tsBlocks.length, 4);
    assert.match(SIGNATURE, /^\/\/ soda-bubble-sdk, ts\/crypto\.ts/);
    assert.match(ONBOARD, /Step 1: onboard/);
    assert.match(TRANSFER, /Steps 2 and 3/);
    assert.match(READ, /Step 4: read/);
  });

  test("onboarding snippet type-checks on its own, with GC_VERIFIER defined", () => {
    assert.deepEqual(diagnose(ONBOARD), []);
    assert.ok(ONBOARD.includes('const GC_VERIFIER = process.env.GC_VERIFIER!; // GCVerifier of this chain, see get_contract_addresses'));
    assert.ok(ONBOARD.indexOf("const GC_VERIFIER") < ONBOARD.indexOf("new Contract(GC_VERIFIER"));
  });

  test("transfer snippet uses the 3-argument soda-bubble-sdk prepareIT256 and only TOKEN and RECIPIENT are placeholders", () => {
    assert.ok(TRANSFER.includes('import { prepareIT256 } from "soda-bubble-sdk";'));
    assert.ok(
      TRANSFER.includes(`const { ciphertext } = prepareIT256(
  value,
  Buffer.from(process.env.USER_AES_KEY!, "hex"),  // standard AES key from onboarding
  Buffer.from(getBytes(signer.address)),          // sender
);`),
    );
    assert.match(TRANSFER, /userAddress: signer\.address/);
    const missing = diagnose(TRANSFER).map((d) => /Cannot find name '(\w+)'/.exec(d)?.[1] ?? d);
    assert.deepEqual(missing.sort(), ["RECIPIENT", "TOKEN"]);
  });

  test("read snippet is self-contained: it type-checks with no undefined names or redeclarations", () => {
    assert.deepEqual(diagnose(READ), []);
  });

  test("read snippet defines GC_VERIFIER before constructing verifier", () => {
    const decl = READ.indexOf("const GC_VERIFIER = process.env.GC_VERIFIER!; // GCVerifier of this chain, see get_contract_addresses");
    const verifier = READ.indexOf(
      'const verifier = new Contract(GC_VERIFIER, ["function getSigners() view returns (address[])", "function getN() view returns (uint256)", "function getT() view returns (uint256)"], new JsonRpcProvider(process.env.RPC_URL));',
    );
    assert.ok(decl >= 0, "GC_VERIFIER declaration missing");
    assert.ok(verifier > decl, "verifier must be constructed after GC_VERIFIER is declared");
    assert.ok(READ.indexOf("verifier.getSigners()") > verifier);
  });

  test("each snippet declares a name at most once", () => {
    for (const block of [ONBOARD, TRANSFER, READ]) {
      assert.equal(diagnose(block).filter((d) => /^(2451|2300|2441):/.test(d)).length, 0);
    }
  });

  test("the guide says each TypeScript snippet is a separate module", () => {
    assert.match(howToTransferTool({ language: "typescript" }).text, /Each TypeScript snippet is a separate ES module/);
  });

  test("the diagnostic helper catches undefined names and redeclarations", () => {
    assert.ok(diagnose("export {};\nconst v = new Contract(GC_VERIFIER, []);").some((d) => d.startsWith("2304:")));
    assert.ok(diagnose("export {};\nconst a = 1;\nconst a = 2;").some((d) => d.startsWith("2451:")));
  });
});

describe("how_to_transfer Python snippet", () => {
  test("uses prepare_IT_256(plaintext, user_aes_key, sender) and unpacks (sender, (high, low))", () => {
    assert.ok(PYTHON.includes("#   prepare_IT_256(plaintext, user_aes_key, sender)"));
    assert.ok(PYTHON.includes("#   recover_user_key(private_key_bytes, encrypted_key_share0, encrypted_key_share1)"));
    assert.ok(
      PYTHON.includes(`_, (ct_high, ct_low) = prepare_IT_256(
    amount_units,
    user_aes_key, account.address,
)`),
    );
    assert.doesNotMatch(PYTHON, /_signature|eip191|func_sig|signing_key|removeprefix/);
  });

  test("computes the amount from the token's decimals(), which is in the ABI", () => {
    assert.ok(PYTHON.includes("amount_units = 25 * 10 ** token.functions.decimals().call()"));
    assert.doesNotMatch(PYTHON, /10\s*\*\*\s*6/);
    assert.match(PYTHON, /\{"type": "function", "name": "decimals", "stateMutability": "view",\s*"inputs": \[\], "outputs": \[\{"type": "uint8"\}\]\}/);
    assert.ok(PYTHON.indexOf('"name": "decimals"') < PYTHON.indexOf("token.functions.decimals()"));
  });

  test("parses as Python 3", (t) => {
    const probe = spawnSync("python3", ["-I", "-c", "import ast, sys; ast.parse(sys.stdin.read())"], { input: PYTHON, encoding: "utf8" });
    if (probe.error) return t.skip("python3 not available");
    assert.equal(probe.status, 0, probe.stderr);
  });
});
