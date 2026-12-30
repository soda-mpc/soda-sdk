import { loadDocsIndex, type DocsIndex } from "./data.js";
import { echo } from "./limits.js";

export interface SearchResult {
  title: string;
  url: string;
  section: string;
  score: number;
  excerpt: string;
}

const STOP_WORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "how", "i", "in", "is",
  "it", "of", "on", "or", "the", "to", "what", "when", "where", "which", "with", "my", "me", "you", "your",
]);

/** Lowercase tokens; keeps identifiers like "erc-7984", "prepareit256", "0x..." intact. */
export function tokenize(text: string): string[] {
  return (text.toLowerCase().match(/[a-z0-9][a-z0-9_\-.$]*[a-z0-9$]|[a-z0-9$]/g) ?? []).filter(
    (t) => !STOP_WORDS.has(t),
  );
}

/** Expand a query token into the variants worth matching ("erc-7984" also matches "erc7984" and "7984"). */
function variants(token: string): string[] {
  const out = new Set([token]);
  if (token.includes("-")) {
    out.add(token.replace(/-/g, ""));
    for (const part of token.split("-")) if (part.length > 2 && !STOP_WORDS.has(part)) out.add(part);
  }
  if (token.length > 4 && token.endsWith("s")) out.add(token.slice(0, -1));
  return [...out];
}

function countOccurrences(haystack: string, needle: string): number {
  if (!needle) return 0;
  let count = 0;
  let i = haystack.indexOf(needle);
  while (i !== -1) {
    count++;
    i = haystack.indexOf(needle, i + needle.length);
  }
  return count;
}

function normalizeDashes(s: string): string {
  return s.replace(/\s*[\u2013\u2014]\s*/g, " - ");
}

/** Build a ~400 character excerpt centered on the densest match in the content. */
export function makeExcerpt(content: string, phrase: string, terms: string[], size = 400): string {
  const flat = normalizeDashes(content.replace(/\s+/g, " ").trim());
  const lower = flat.toLowerCase();
  let pos = phrase ? lower.indexOf(phrase) : -1;
  if (pos === -1) {
    // Pick the window that contains the largest number of distinct terms.
    let bestPos = -1;
    let bestHits = 0;
    for (const term of terms) {
      let i = lower.indexOf(term);
      while (i !== -1) {
        const windowText = lower.slice(Math.max(0, i - size / 2), i + size / 2);
        const hits = terms.filter((t) => windowText.includes(t)).length;
        if (hits > bestHits) {
          bestHits = hits;
          bestPos = i;
        }
        i = lower.indexOf(term, i + term.length);
      }
    }
    pos = bestPos;
  }
  if (pos === -1 || flat.length <= size) return flat.length <= size ? flat : `${flat.slice(0, size).trimEnd()}...`;

  let start = Math.max(0, pos - Math.floor(size / 3));
  let end = Math.min(flat.length, start + size);
  start = Math.max(0, end - size);
  if (start > 0) {
    const space = flat.indexOf(" ", start);
    if (space !== -1 && space < pos) start = space + 1;
  }
  if (end < flat.length) {
    const space = flat.lastIndexOf(" ", end);
    if (space > pos) end = space;
  }
  return `${start > 0 ? "..." : ""}${flat.slice(start, end).trim()}${end < flat.length ? "..." : ""}`;
}

export function searchDocs(query: string, limit = 5, index: DocsIndex = loadDocsIndex()): SearchResult[] {
  const phrase = query.trim().toLowerCase().replace(/\s+/g, " ");
  const tokens = [...new Set(tokenize(query))];
  if (tokens.length === 0 && !phrase) return [];
  const termGroups = tokens.map(variants);
  const allTerms = [...new Set(termGroups.flat())];

  const results: SearchResult[] = [];
  for (const page of index.pages) {
    const titleLower = page.title.toLowerCase();
    for (const section of page.sections) {
      const headingLower = section.heading.toLowerCase();
      const bodyLower = section.content.toLowerCase();
      let score = 0;
      let matchedGroups = 0;

      for (const group of termGroups) {
        let groupScore = 0;
        for (const term of group) {
          const weight = term === group[0] ? 1 : 0.6;
          const tf = countOccurrences(bodyLower, term);
          if (tf > 0) groupScore += weight * (1 + Math.log2(1 + tf)) * 2;
          if (titleLower.includes(term)) groupScore += weight * 6;
          if (headingLower.includes(term)) groupScore += weight * 4;
        }
        if (groupScore > 0) matchedGroups++;
        score += groupScore;
      }
      if (score === 0) continue;

      // Exact phrase boosts (only meaningful for multi-character phrases).
      if (phrase.length > 2) {
        if (bodyLower.includes(phrase)) score += 10 + 2 * Math.min(5, countOccurrences(bodyLower, phrase));
        if (titleLower.includes(phrase)) score += 15;
        if (headingLower.includes(phrase)) score += 10;
      }
      // Reward sections that match every query term.
      if (termGroups.length > 1) score *= 0.5 + 0.5 * (matchedGroups / termGroups.length);

      results.push({
        title: page.title,
        url: page.url,
        section: section.heading,
        score: Math.round(score * 100) / 100,
        excerpt: makeExcerpt(section.content, phrase, allTerms),
      });
    }
  }

  results.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));

  // Keep results diverse: no more than two sections per page.
  const perPage = new Map<string, number>();
  const out: SearchResult[] = [];
  for (const r of results) {
    const n = perPage.get(r.url) ?? 0;
    if (n >= 2) continue;
    perPage.set(r.url, n + 1);
    out.push(r);
    if (out.length >= limit) break;
  }
  return out;
}

/** Shown with every search result: the snapshot is quoted verbatim, the tool notes are reviewed wording. */
export const SEARCH_RESULT_LABEL = "Excerpt from the docs snapshot; the tool notes above take precedence";

export function formatSearchResults(query: string, results: SearchResult[]): string {
  const shown = echo(query);
  if (results.length === 0) {
    return `No documentation sections matched "${shown}". Try other keywords, for example "ERC-7984", "wrap", "GCACL", "EncryptToUser" or "prepareIT256".`;
  }
  const lines = [`Found ${results.length} documentation section(s) for "${shown}" (source: https://docs.sodalabs.xyz):`, ""];
  results.forEach((r, i) => {
    lines.push(`${i + 1}. ${r.title} > ${r.section}`);
    lines.push(`   URL: ${r.url}`);
    lines.push(`   Score: ${r.score}`);
    lines.push(`   Note: ${SEARCH_RESULT_LABEL}.`);
    lines.push(`   Excerpt: ${r.excerpt}`);
    lines.push("");
  });
  return lines.join("\n").trimEnd();
}
