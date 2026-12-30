// Input and output size limits. Every free-text input is capped in the zod schemas, and
// anything echoed back to the caller is truncated, so a caller cannot use this server to
// reflect large or crafted payloads back into a model's context.

/** Maximum length of the search_docs query. */
export const MAX_QUERY_LENGTH = 200;
/** Maximum length of any chain name, alias or chain ID input. */
export const MAX_CHAIN_LENGTH = 64;
/** Maximum length of a caller-supplied value when it is quoted back in a response. */
export const MAX_ECHO_LENGTH = 80;
/** Maximum length of any tool response text (the largest bundled response is about 21k). */
export const MAX_RESPONSE_LENGTH = 64_000;

export const TRUNCATION_MARKER = "...";
export const RESPONSE_TRUNCATION_NOTE = "\n\n[Response truncated]";

/** Truncate a string to at most `max` characters (marker included), without splitting a surrogate pair. */
export function truncate(value: string, max: number, marker = TRUNCATION_MARKER): string {
  if (value.length <= max) return value;
  let cut = Math.max(0, max - marker.length);
  const code = value.charCodeAt(cut - 1);
  if (cut > 0 && code >= 0xd800 && code <= 0xdbff) cut--; // do not leave a lone high surrogate
  return value.slice(0, cut) + marker.slice(0, max);
}

/**
 * Make a caller-supplied value safe to quote back: control characters (including newlines)
 * become spaces, whitespace is collapsed, and the result is capped at MAX_ECHO_LENGTH.
 */
export function echo(value: string, max = MAX_ECHO_LENGTH): string {
  const flat = value.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ").replace(/\s+/g, " ").trim();
  return truncate(flat, max);
}

/** Cap the full text of a tool response. */
export function capResponse(text: string, max = MAX_RESPONSE_LENGTH): string {
  return truncate(text, max, RESPONSE_TRUNCATION_NOTE);
}
