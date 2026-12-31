// The bundled docs snapshot leaves out the ERC-7984 observer section and the glossary observer
// sentence until docs#16 lands, plus the Welcome-page extensions sentence and the RSA page's unverified
// onboarding example, and every search result carries the snapshot label.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadDocsIndex } from "../src/data.js";
import { SEARCH_RESULT_LABEL, searchDocs } from "../src/search.js";
import { searchDocsTool } from "../src/tools.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(here, "..", ".."); // dist/test -> mcp/

interface Section { heading: string; content: string }
interface Page { title: string; url: string; sections: Section[] }
interface Exclusions {
  sections: Array<{ page: string; heading: string }>;
  sentences: Array<{ page: string; heading: string; sentence: string }>;
}
interface BuildScript {
  EXCLUSIONS: Exclusions;
  EXCLUDED_TEXT_RE: RegExp;
  applyExclusions(pages: Page[], exclusions?: Exclusions): { pages: Page[]; applied: string[]; missing: string[] };
  assertNoExcludedText(pages: Page[]): void;
  buildDocsIndex(
    text: string,
    generatedAt: string,
    opts?: { exclusions?: Exclusions; report?: (r: { applied: string[]; missing: string[] }) => void },
  ): { generatedAt: string; pages: Page[] };
}
const loadScript = () =>
  import(pathToFileURL(path.join(pkgRoot, "scripts", "build-docs-index.mjs")).href) as Promise<BuildScript>;

const ERC_PAGE = "ERC-7984 confidential tokens";
const OBSERVER_SECTION = "Observers and selective disclosure";
const GLOSSARY_PAGE = "Glossary & Concepts";
const GLOSSARY_SECTION = "ZK Building Block, Verifiable Privacy & Selective Disclosure";
const GLOSSARY_SENTENCE =
  "For ERC-7984 tokens, the optional observer extension can give auditors and regulators view-only access: **privacy on YOUR terms**.";

const WELCOME_PAGE = "Welcome";
const WELCOME_SENTENCE = "Optional extensions support selective disclosure and view-only access for auditors and regulators.";

const RSA_PAGE = "RSA encryption scheme";
const ECDSA_PAGE = "ECDSA Signature";
const ONBOARD_EXAMPLE = "Example usage - Onboard user";

const OBSERVER_WORDING =/observer extension|give observers|isObserver|totalSupplyObserver|Observers can read/i;
const QUERIES = ["auditor", "regulator", "observer", "observers", "selective disclosure", "view access", "isObserver", "privacy on your terms"];

describe("bundled docs index exclusions", () => {
  const index = loadDocsIndex();
  const page = (title: string) => index.pages.find((p) => p.title === title)!;

  test("the ERC-7984 observer section is not in the index, and the rest of that page is", () => {
    const erc = page(ERC_PAGE);
    assert.ok(erc, "ERC-7984 page missing");
    assert.ok(!erc.sections.some((s) => s.heading === OBSERVER_SECTION));
    assert.ok(erc.sections.length >= 5, `ERC-7984 page has only ${erc.sections.length} sections`);
  });

  test("the glossary observer sentence is removed and the rest of the section is kept verbatim", () => {
    const s = page(GLOSSARY_PAGE).sections.find((x) => x.heading === GLOSSARY_SECTION)!;
    assert.ok(s, "glossary section missing");
    assert.ok(!s.content.includes("observer"));
    assert.equal(
      s.content,
      "Garbled circuits are a well-known **building block used in zero-knowledge (ZK) constructions**. While Bubble does not rely on standalone SNARK/STARK proving circuits, it delivers private transfers, hidden amounts, shielded balances, verifiable execution, and optional **selective disclosure** via GC-MPC. Encrypted values are governed by an on-chain **Access Control List (ACL)**.",
    );
  });

  test("the Welcome-page extensions sentence is removed and the surrounding text is kept", () => {
    const s = page(WELCOME_PAGE).sections.find((x) => x.heading === WELCOME_PAGE)!;
    assert.ok(s, "Welcome section missing");
    assert.ok(!s.content.includes("Optional extensions support"));
    assert.ok(
      s.content.includes(
        "keeping balances and confidential payment amounts encrypted on public blockchains. Garbled circuits provide one-time FHE",
      ),
    );
    for (const p of index.pages) {
      for (const x of p.sections) assert.ok(!x.content.includes(WELCOME_SENTENCE), `${p.title} > ${x.heading}`);
    }
  });

  test("the RSA page's unverified onboarding example is not in the index, and the verified examples are", () => {
    const rsa = page(RSA_PAGE);
    assert.ok(rsa, "RSA page missing");
    assert.deepEqual(rsa.sections.map((s) => s.heading), [RSA_PAGE]);
    const ecdsa = page(ECDSA_PAGE).sections.find((s) => s.heading === ONBOARD_EXAMPLE)!;
    assert.ok(ecdsa, "verified ECDSA onboarding example missing");
    assert.match(ecdsa.content, /verify_signatures\(response\.rsa_ciphertexts/);
    assert.ok(page("Onboard a user").sections.some((s) => s.heading === "Example script" && s.content.includes("verify_signatures(")));
    // Every example that reconstructs the AES key from the shares also verifies the signatures.
    for (const p of index.pages) {
      for (const s of p.sections) {
        if (/user_aes_key = bytes\(a \^ b|recover_user_key\(private_key_bytes, ciphertext|reconstructUserKey\(privateKey,/.test(s.content)) {
          assert.match(s.content, /verify_signatures\(|verifySignatures\(/, `${p.title} > ${s.heading}`);
        }
      }
    }
  });

  test("no observer-extension wording remains anywhere in the index", async () => {
    const { EXCLUDED_TEXT_RE, assertNoExcludedText } = await loadScript();
    assert.doesNotThrow(() => assertNoExcludedText(index.pages));
    for (const p of index.pages) {
      for (const s of p.sections) {
        assert.doesNotMatch(`${s.heading}\n${s.content}`, EXCLUDED_TEXT_RE, `${p.title} > ${s.heading}`);
        // The only remaining "observer" is the generic "hidden from unauthorized observers".
        for (const m of s.content.matchAll(/observer/gi)) {
          assert.equal(s.content.slice(m.index - 13, m.index + 9), "unauthorized observers", `${p.title} > ${s.heading}`);
        }
      }
    }
  });

  for (const query of QUERIES) {
    test(`search_docs "${query}" returns no excluded passage`, () => {
      for (const r of searchDocs(query, 15)) {
        assert.notEqual(r.section, OBSERVER_SECTION);
        assert.doesNotMatch(r.excerpt, OBSERVER_WORDING);
      }
      const excerpts = searchDocsTool({ query, limit: 15 }).text.split("\n").filter((l) => l.startsWith("   Excerpt: "));
      for (const e of excerpts) assert.doesNotMatch(e, OBSERVER_WORDING);
    });
  }
});

describe("search_docs result label", () => {
  test("label text is exact", () => {
    assert.equal(SEARCH_RESULT_LABEL, "Excerpt from the docs snapshot; the tool notes above take precedence");
  });

  for (const query of ["auditor", "ERC-7984 wrap", "GCACL", "Security", "token"]) {
    test(`every result for "${query}" carries the label`, () => {
      const text = searchDocsTool({ query, limit: 15 }).text;
      const results = (text.match(/^\d+\. /gm) ?? []).length;
      const labels = text.split(`   Note: ${SEARCH_RESULT_LABEL}.`).length - 1;
      assert.ok(results > 0, "expected results");
      assert.equal(labels, results);
      // The label sits inside each result, after its score and before its excerpt.
      for (const block of text.split(/\n\n(?=\d+\. )/).slice(1)) {
        assert.match(block, new RegExp(`Score: [^\\n]+\\n   Note: ${SEARCH_RESULT_LABEL.replace(/[.;]/g, "\\$&")}\\.\\n   Excerpt: `));
      }
    });
  }
});

describe("build-docs-index exclusions (fixture)", () => {
  const FIXTURE = [
    "# Welcome (https://docs.sodalabs.xyz/)",
    "",
    "Bubble keeps amounts encrypted on public blockchains. " + WELCOME_SENTENCE + " Garbled circuits stay.",
    "",
    "# Glossary & Concepts (https://docs.sodalabs.xyz/glossary)",
    "",
    `## ${GLOSSARY_SECTION}`,
    "",
    `Encrypted values are governed by an on-chain **Access Control List (ACL)**. ${GLOSSARY_SENTENCE}`,
    "",
    "## Other term",
    "",
    "Unrelated text stays.",
    "",
    "# ERC-7984 confidential tokens (https://docs.sodalabs.xyz/developer-guides/erc-7984-confidential-tokens)",
    "",
    "## Wrapping",
    "",
    "Wrap text stays.",
    "",
    `## ${OBSERVER_SECTION} [#observers-and-selective-disclosure]`,
    "",
    "* **Observers.** An issuer can give observers view access. isObserver manages the role.",
    "",
    "## Gasless",
    "",
    "Gasless text stays.",
    "",
    "# RSA encryption scheme (https://docs.sodalabs.xyz/user-interface/user-sdk/rsa-encryption-scheme)",
    "",
    "RSA functions stay.",
    "",
    `## ${ONBOARD_EXAMPLE}`,
    "",
    "Unverified onboarding example.",
    "",
    "# ECDSA Signature (https://docs.sodalabs.xyz/user-interface/user-sdk/ecdsa-signature)",
    "",
    `## ${ONBOARD_EXAMPLE}`,
    "",
    "Verified onboarding example stays.",
    "",
  ].join("\n");

  test("buildDocsIndex drops both sections and both sentences and reports all four", async () => {
    const { buildDocsIndex } = await loadScript();
    let report: { applied: string[]; missing: string[] } | undefined;
    const built = buildDocsIndex(FIXTURE, "2026-01-01T00:00:00.000Z", { report: (r) => (report = r) });
    const glossary = built.pages.find((p) => p.title === GLOSSARY_PAGE)!;
    const erc = built.pages.find((p) => p.title === ERC_PAGE)!;
    assert.deepEqual(erc.sections.map((s) => s.heading), ["Wrapping", "Gasless"]);
    assert.equal(glossary.sections.find((s) => s.heading === GLOSSARY_SECTION)!.content, "Encrypted values are governed by an on-chain **Access Control List (ACL)**.");
    assert.equal(glossary.sections.find((s) => s.heading === "Other term")!.content, "Unrelated text stays.");
    const welcome = built.pages.find((p) => p.title === WELCOME_PAGE)!;
    assert.equal(welcome.sections.find((s) => s.heading === WELCOME_PAGE)!.content, "Bubble keeps amounts encrypted on public blockchains. Garbled circuits stay.");
    const rsa = built.pages.find((p) => p.title === RSA_PAGE)!;
    assert.deepEqual(rsa.sections.map((s) => [s.heading, s.content]), [[RSA_PAGE, "RSA functions stay."]]);
    const ecdsa = built.pages.find((p) => p.title === ECDSA_PAGE)!;
    assert.deepEqual(ecdsa.sections.map((s) => [s.heading, s.content]), [[ONBOARD_EXAMPLE, "Verified onboarding example stays."]]);
    assert.equal(report!.applied.length, 4);
    assert.deepEqual(report!.missing, []);
    assert.equal(built.generatedAt, "2026-01-01T00:00:00.000Z");
  });

  test("without exclusions the fixture fails the excluded-wording check", async () => {
    const { buildDocsIndex } = await loadScript();
    assert.throws(() => buildDocsIndex(FIXTURE, "x", { exclusions: { sections: [], sentences: [] } }), /Excluded wording/);
  });

  test("an exclusion that no longer matches (docs updated) is reported as missing, not an error", async () => {
    const { applyExclusions, EXCLUSIONS } = await loadScript();
    const pages: Page[] = [{ title: GLOSSARY_PAGE, url: "u", sections: [{ heading: GLOSSARY_SECTION, content: "Updated text." }] }];
    const r = applyExclusions(pages, EXCLUSIONS);
    assert.equal(r.applied.length, 0);
    assert.equal(r.missing.length, EXCLUSIONS.sections.length + EXCLUSIONS.sentences.length);
    assert.equal(r.pages[0]!.sections[0]!.content, "Updated text.");
  });

  test("applyExclusions does not mutate its input and keeps pages that have no sections", async () => {
    const { applyExclusions, EXCLUSIONS } = await loadScript();
    const pages: Page[] = [
      { title: ERC_PAGE, url: "u", sections: [{ heading: OBSERVER_SECTION, content: "x" }] },
      { title: "Empty page", url: "v", sections: [] },
    ];
    const r = applyExclusions(pages, EXCLUSIONS);
    assert.equal(pages[0]!.sections.length, 1);
    assert.deepEqual(r.pages.map((p) => [p.title, p.sections.length]), [[ERC_PAGE, 0], ["Empty page", 0]]);
  });

  test("the configured exclusions are exactly the two docs#16 passages, the Welcome sentence and the RSA onboarding example", async () => {
    const { EXCLUSIONS } = await loadScript();
    assert.deepEqual(EXCLUSIONS.sections, [
      { page: ERC_PAGE, heading: OBSERVER_SECTION },
      { page: RSA_PAGE, heading: ONBOARD_EXAMPLE },
    ]);
    assert.deepEqual(EXCLUSIONS.sentences, [
      { page: GLOSSARY_PAGE, heading: GLOSSARY_SECTION, sentence: GLOSSARY_SENTENCE },
      { page: WELCOME_PAGE, heading: WELCOME_PAGE, sentence: WELCOME_SENTENCE },
    ]);
  });
});
