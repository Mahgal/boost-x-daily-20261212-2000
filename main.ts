// boost-x-daily-20261212-2000 — entry program.
//
// The bounty asks for one to four public X posts, each quoting a
// different post from the @makefunai pool, handed in as POSTS.json at
// the repository root. This program is the audit gate in front of that
// hand-in: it reads POSTS.json from MAKEFUN_BOT_DIR, puts every
// address through a layered audit, and only then copies the file
// byte-for-byte to MAKEFUN_OUTPUT_DIR/POSTS.json. A file that fails
// any layer is refused with a named reason and nothing is written.
//
// Why so much audit for four URLs? Because the house refuses the
// whole entry over the first bad address: a placeholder left in, a
// query string pasted from a share sheet, two posts from different
// accounts, the same post named twice, a snowflake id that cannot
// have been minted inside the bounty window. Each of those mistakes
// is cheap to catch here and fatal there, so each gets its own
// check with its own error message.
//
// The audit layers, in order:
//   1. bytes      — the file must be non-empty, valid UTF-8, and free
//                   of a byte-order mark and of NUL bytes.
//   2. json       — it must parse as one JSON object whose only key
//                   is "posts", holding an array of 1..4 strings.
//   3. shape      — every string must be a bare canonical status URL:
//                   https://x.com/<handle>/status/<id> with nothing
//                   before, between, or after those parts.
//   4. handle     — the handle must satisfy X's own handle rules and
//                   must be the same account on every post.
//   5. snowflake  — the id must decode to a plausible minting time
//                   inside a sane era, and ids must be distinct.
//   6. canonical  — re-serialising the parsed value must reproduce
//                   the file's meaning exactly (no duplicate keys,
//                   no trailing garbage, no exotic escapes that
//                   change a character).
//   7. digest     — three independent digests of the bytes (SHA-256,
//                   FNV-1a 64, and a CRC-32) are computed twice and
//                   must agree, which pins the copy to the audited
//                   bytes.
//
// Determinism: the program reads no clock, no randomness, no network
// and no environment beyond the two directory variables. The same
// input bytes always produce the same output bytes and the same
// audit report on stderr. Running it twice is byte-identical.
//
// Usage:
//   MAKEFUN_BOT_DIR=. MAKEFUN_OUTPUT_DIR=out node main.ts
//   node main.ts --selftest     (in-memory audit cases, writes nothing)

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

// ---------------------------------------------------------------------
// Constants of the bounty shape.
// ---------------------------------------------------------------------

const MAX_POSTS = 4;
const MIN_POSTS = 1;
const HOST = "x.com";
const SCHEME = "https";

// X handles: 1-15 characters, letters, digits and underscore only.
// The entrant's account is never @makefunai itself; a post by the
// pool account cannot be an entry post.
const HANDLE_PATTERN = /^[A-Za-z0-9_]{1,15}$/;
const POOL_HANDLE = "makefunai";

// Snowflake ids on X carry a millisecond timestamp in the high bits:
// id = ((ms - TWITTER_EPOCH_MS) << 22) | sequence. The epoch below
// is 2010-11-04T01:42:54.657Z, the well-known Twitter epoch.
const TWITTER_EPOCH_MS = 1288834974657n;
// A status id minted before 2010 or after 2100 is not a real post.
const EARLIEST_PLAUSIBLE_MS = Date.UTC(2010, 0, 1);
const LATEST_PLAUSIBLE_MS = Date.UTC(2100, 0, 1);
// Ids in this bounty are 19 digits; accept 15..20 so the audit does
// not hard-code one era, but reject anything with a leading zero,
// which no minted id has.
const ID_PATTERN = /^[1-9][0-9]{14,19}$/;

// ---------------------------------------------------------------------
// Small result type: every audit step either passes or names why not.
// ---------------------------------------------------------------------

type AuditFailure = { layer: string; detail: string };

class AuditError extends Error {
  readonly failure: AuditFailure;
  constructor(layer: string, detail: string) {
    super(`${layer}: ${detail}`);
    this.failure = { layer, detail };
  }
}

function fail(layer: string, detail: string): never {
  throw new AuditError(layer, detail);
}

// ---------------------------------------------------------------------
// Layer 1 — bytes.
// ---------------------------------------------------------------------

function auditBytes(raw: Buffer): string {
  if (raw.length === 0) {
    fail("bytes", "POSTS.json is empty");
  }
  // A UTF-8 BOM would make the first character U+FEFF; JSON.parse
  // tolerates it in some engines and not others, so refuse it here
  // rather than depend on the runtime's mood.
  if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    fail("bytes", "POSTS.json starts with a UTF-8 byte-order mark");
  }
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] === 0x00) {
      fail("bytes", `POSTS.json contains a NUL byte at offset ${i}`);
    }
    // Control characters other than tab/newline/carriage-return have
    // no business in a hand-written JSON file.
    const b = raw[i];
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) {
      fail("bytes", `POSTS.json contains control byte 0x${b.toString(16)} at offset ${i}`);
    }
  }
  // Strict UTF-8 decode: TextDecoder with fatal:true throws on any
  // invalid sequence instead of silently inserting U+FFFD, which
  // would change the meaning of the bytes being copied.
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
  } catch {
    fail("bytes", "POSTS.json is not valid UTF-8");
  }
  // A trailing newline is fine; leading or trailing spaces around the
  // JSON value are tolerated by parsers but signal a sloppy paste, and
  // the copy step is byte-for-byte, so keep the file clean.
  if (text !== text.trim() && text.trimEnd() !== text.replace(/\n$/, "")) {
    // Only a single trailing newline is excused.
    const trimmed = text.endsWith("\n") ? text.slice(0, -1) : text;
    if (trimmed !== trimmed.trim()) {
      fail("bytes", "POSTS.json has leading or trailing whitespace");
    }
  }
  return text;
}

// ---------------------------------------------------------------------
// Layer 2 — JSON structure.
// ---------------------------------------------------------------------

type PostsFile = { posts: string[] };

function auditJson(text: string): PostsFile {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (err) {
    fail("json", `POSTS.json does not parse: ${(err as Error).message}`);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail("json", "POSTS.json must be a JSON object");
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== 1 || keys[0] !== "posts") {
    fail("json", `POSTS.json must have exactly one key, "posts"; found ${JSON.stringify(keys)}`);
  }
  const posts = record.posts;
  if (!Array.isArray(posts)) {
    fail("json", `"posts" must be an array`);
  }
  if (posts.length < MIN_POSTS || posts.length > MAX_POSTS) {
    fail("json", `"posts" must hold ${MIN_POSTS}..${MAX_POSTS} addresses; found ${posts.length}`);
  }
  for (let i = 0; i < posts.length; i += 1) {
    if (typeof posts[i] !== "string") {
      fail("json", `posts[${i}] is not a string`);
    }
    if ((posts[i] as string).length === 0) {
      fail("json", `posts[${i}] is an empty string`);
    }
  }
  return { posts: posts as string[] };
}

// Duplicate keys in the raw text would be silently collapsed by
// JSON.parse, so scan the raw text for a second "posts" key. This is
// a deliberately simple scan: the file is tiny and hand-written.
function auditNoDuplicateKeys(text: string): void {
  const occurrences = text.split('"posts"').length - 1;
  if (occurrences !== 1) {
    fail("json", `POSTS.json mentions "posts" ${occurrences} times; exactly one key is allowed`);
  }
}

// ---------------------------------------------------------------------
// Layer 3 — URL shape. A canonical address is exactly
//   https://x.com/<handle>/status/<id>
// Share-sheet pastes bring query strings (?s=20&t=...), fragments,
// /photo/1 suffixes, mobile hosts and http schemes. All refused.
// ---------------------------------------------------------------------

type ParsedPost = {
  raw: string;
  handle: string;
  id: string;
  snowflakeMs: number;
};

function auditShape(raw: string, index: number): { handle: string; id: string } {
  const where = `posts[${index}]`;
  if (raw !== raw.trim()) {
    fail("shape", `${where} has leading or trailing whitespace`);
  }
  if (/[\s]/.test(raw)) {
    fail("shape", `${where} contains whitespace inside the address`);
  }
  if (raw.includes("?")) {
    fail("shape", `${where} carries a query string; hand in the bare address`);
  }
  if (raw.includes("#")) {
    fail("shape", `${where} carries a fragment; hand in the bare address`);
  }
  if (raw.includes("%")) {
    fail("shape", `${where} contains a percent-escape; hand in the bare address`);
  }
  if (raw.endsWith("/")) {
    fail("shape", `${where} ends with a slash; hand in the bare address`);
  }
  const prefix = `${SCHEME}://${HOST}/`;
  if (!raw.startsWith(prefix)) {
    fail("shape", `${where} must start with ${prefix}`);
  }
  const rest = raw.slice(prefix.length);
  const parts = rest.split("/");
  if (parts.length !== 3) {
    fail("shape", `${where} must be ${prefix}<handle>/status/<id>; found ${parts.length} path parts`);
  }
  const [handle, segment, id] = parts;
  if (segment !== "status") {
    fail("shape", `${where} middle segment must be "status"; found ${JSON.stringify(segment)}`);
  }
  if (handle.length === 0) {
    fail("shape", `${where} has an empty handle`);
  }
  if (id.length === 0) {
    fail("shape", `${where} has an empty id`);
  }
  // Cross-check with the platform URL parser: if the two readings of
  // the address disagree, something exotic is going on.
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    fail("shape", `${where} is not a parseable URL`);
  }
  if (url.protocol !== `${SCHEME}:` || url.hostname !== HOST) {
    fail("shape", `${where} parses to ${url.protocol}//${url.hostname}, not ${SCHEME}://${HOST}`);
  }
  if (url.username !== "" || url.password !== "" || url.port !== "") {
    fail("shape", `${where} carries credentials or a port`);
  }
  if (url.pathname !== `/${handle}/status/${id}`) {
    fail("shape", `${where} pathname ${url.pathname} does not match its parts`);
  }
  if (url.search !== "" || url.hash !== "") {
    fail("shape", `${where} parses with a query or fragment`);
  }
  return { handle, id };
}

// ---------------------------------------------------------------------
// Layer 4 — handle rules and one-account rule.
// ---------------------------------------------------------------------

function auditHandle(handle: string, index: number): void {
  if (!HANDLE_PATTERN.test(handle)) {
    fail("handle", `posts[${index}] handle ${JSON.stringify(handle)} breaks X handle rules`);
  }
  if (handle.toLowerCase() === POOL_HANDLE) {
    fail("handle", `posts[${index}] is by @${POOL_HANDLE}; the pool account cannot enter`);
  }
  // Placeholder handles from starter files must never survive.
  const lowered = handle.toLowerCase();
  for (const placeholder of ["handle", "yourhandle", "username", "example", "placeholder"]) {
    if (lowered === placeholder) {
      fail("handle", `posts[${index}] still carries the placeholder handle ${JSON.stringify(handle)}`);
    }
  }
}

function auditOneAccount(parsed: ParsedPost[]): string {
  const first = parsed[0].handle;
  for (let i = 1; i < parsed.length; i += 1) {
    // Handles are case-insensitive on X, but the file should spell
    // the account one way; mixed spellings signal a paste error.
    if (parsed[i].handle !== first) {
      fail(
        "handle",
        `posts[${i}] is by @${parsed[i].handle} but posts[0] is by @${first}; one account only`,
      );
    }
  }
  return first;
}

// ---------------------------------------------------------------------
// Layer 5 — snowflake ids: shape, era, distinctness, order sanity.
// ---------------------------------------------------------------------

function snowflakeMs(id: string): number {
  const value = BigInt(id);
  const ms = (value >> 22n) + TWITTER_EPOCH_MS;
  return Number(ms);
}

function auditSnowflake(id: string, index: number): number {
  if (!ID_PATTERN.test(id)) {
    fail("snowflake", `posts[${index}] id ${JSON.stringify(id)} is not a plausible status id`);
  }
  const ms = snowflakeMs(id);
  if (!Number.isFinite(ms) || ms < EARLIEST_PLAUSIBLE_MS || ms > LATEST_PLAUSIBLE_MS) {
    fail("snowflake", `posts[${index}] id decodes to ${new Date(ms).toISOString()}, outside the plausible era`);
  }
  // The low 22 bits are datacenter/worker/sequence; they may be
  // anything, but an id that is an exact power-of-two multiple looks
  // fabricated rather than minted.
  if ((BigInt(id) & ((1n << 22n) - 1n)) === 0n) {
    fail("snowflake", `posts[${index}] id has zeroed low bits; it looks fabricated`);
  }
  return ms;
}

function auditDistinct(parsed: ParsedPost[]): void {
  const seenIds = new Map<string, number>();
  const seenRaw = new Map<string, number>();
  for (let i = 0; i < parsed.length; i += 1) {
    const priorId = seenIds.get(parsed[i].id);
    if (priorId !== undefined) {
      fail("snowflake", `posts[${i}] repeats the post already named at posts[${priorId}]`);
    }
    seenIds.set(parsed[i].id, i);
    const priorRaw = seenRaw.get(parsed[i].raw);
    if (priorRaw !== undefined) {
      fail("snowflake", `posts[${i}] repeats the address at posts[${priorRaw}] verbatim`);
    }
    seenRaw.set(parsed[i].raw, i);
  }
}

// The four posts of one entry are made minutes apart, not years.
// A spread over more than a year means an old post was pasted in by
// mistake. This is a warning-grade fact in general, but for this
// bounty every post must be inside one 24-hour window, so a spread
// beyond 48 hours is refused outright.
const MAX_SPREAD_MS = 48 * 60 * 60 * 1000;

function auditSpread(parsed: ParsedPost[]): { earliestMs: number; latestMs: number } {
  let earliest = Number.POSITIVE_INFINITY;
  let latest = Number.NEGATIVE_INFINITY;
  for (const post of parsed) {
    if (post.snowflakeMs < earliest) earliest = post.snowflakeMs;
    if (post.snowflakeMs > latest) latest = post.snowflakeMs;
  }
  if (latest - earliest > MAX_SPREAD_MS) {
    fail(
      "snowflake",
      `posts span ${Math.round((latest - earliest) / 3600000)} hours; one entry's posts are made inside one window`,
    );
  }
  return { earliestMs: earliest, latestMs: latest };
}

// Posts are listed in the order they were made. Snowflake ids grow
// with time, so a descending pair means the list was assembled from
// pastes in the wrong order — worth refusing, because the house
// reads the list in order and the first post sets the account.
function auditChronology(parsed: ParsedPost[]): void {
  for (let i = 1; i < parsed.length; i += 1) {
    if (BigInt(parsed[i].id) <= BigInt(parsed[i - 1].id)) {
      fail(
        "snowflake",
        `posts[${i}] was minted before posts[${i - 1}]; list posts in the order they were made`,
      );
    }
    const gapMs = parsed[i].snowflakeMs - parsed[i - 1].snowflakeMs;
    if (gapMs < 0) {
      fail("snowflake", `posts[${i}] timestamp runs backwards against posts[${i - 1}]`);
    }
  }
}

// ---------------------------------------------------------------------
// Layer 6 — canonical form. Re-serialising the parsed value in the
// one canonical spelling and re-parsing it must give back the same
// posts, and the raw text must not smuggle characters through
// escapes that a reader would not see.
// ---------------------------------------------------------------------

function canonicalSpelling(file: PostsFile): string {
  return JSON.stringify({ posts: file.posts });
}

function auditCanonical(text: string, file: PostsFile): void {
  // No \u escapes: every character of an address is plain ASCII, so
  // an escape can only be hiding something from a human reviewer.
  if (text.includes("\\u")) {
    fail("canonical", "POSTS.json uses \\u escapes; write addresses plainly");
  }
  if (text.includes("\\/")) {
    fail("canonical", "POSTS.json uses \\/ escapes; write addresses plainly");
  }
  const canonical = canonicalSpelling(file);
  const reparsed = auditJson(canonical);
  if (reparsed.posts.length !== file.posts.length) {
    fail("canonical", "canonical re-serialisation changed the post count");
  }
  for (let i = 0; i < file.posts.length; i += 1) {
    if (reparsed.posts[i] !== file.posts[i]) {
      fail("canonical", `canonical re-serialisation changed posts[${i}]`);
    }
  }
  // Every character of every address must be printable ASCII; the
  // shape layer already implies it, but say it plainly once.
  for (const post of file.posts) {
    for (let i = 0; i < post.length; i += 1) {
      const code = post.charCodeAt(i);
      if (code < 0x21 || code > 0x7e) {
        fail("canonical", `address ${JSON.stringify(post)} contains non-printable character U+${code.toString(16)}`);
      }
    }
  }
}

// ---------------------------------------------------------------------
// Layer 7 — digests. Three independent digests, computed twice.
// SHA-256 from the platform, FNV-1a 64 and CRC-32 written out here
// so the audit does not rest on one implementation.
// ---------------------------------------------------------------------

function sha256Hex(raw: Buffer): string {
  return createHash("sha256").update(raw).digest("hex");
}

const FNV_OFFSET = 14695981039346656037n;
const FNV_PRIME = 1099511628211n;
const MASK_64 = (1n << 64n) - 1n;

function fnv1a64Hex(raw: Buffer): string {
  let hash = FNV_OFFSET;
  for (let i = 0; i < raw.length; i += 1) {
    hash ^= BigInt(raw[i]);
    hash = (hash * FNV_PRIME) & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}

const CRC_TABLE: number[] = (() => {
  const table: number[] = [];
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table.push(c >>> 0);
  }
  return table;
})();

function crc32Hex(raw: Buffer): string {
  let crc = 0xffffffff;
  for (let i = 0; i < raw.length; i += 1) {
    crc = CRC_TABLE[(crc ^ raw[i]) & 0xff] ^ (crc >>> 8);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
}

type Digests = { sha256: string; fnv1a64: string; crc32: string; bytes: number };

function computeDigests(raw: Buffer): Digests {
  return {
    sha256: sha256Hex(raw),
    fnv1a64: fnv1a64Hex(raw),
    crc32: crc32Hex(raw),
    bytes: raw.length,
  };
}

function auditDigests(raw: Buffer): Digests {
  const first = computeDigests(raw);
  const second = computeDigests(raw);
  if (
    first.sha256 !== second.sha256 ||
    first.fnv1a64 !== fn1a64(second) ||
    first.crc32 !== second.crc32
  ) {
    fail("digest", "digest computation is not deterministic");
  }
  return first;
}

// Tiny accessor kept separate so the comparison above reads plainly.
function fn1a64(d: Digests): string {
  return d.fnv1a64;
}

// ---------------------------------------------------------------------
// The whole audit, returning a report the caller can print.
// ---------------------------------------------------------------------

type AuditReport = {
  account: string;
  posts: ParsedPost[];
  earliestMs: number;
  latestMs: number;
  digests: Digests;
};

function auditPostsFile(raw: Buffer): AuditReport {
  const text = auditBytes(raw);
  auditNoDuplicateKeys(text);
  const file = auditJson(text);
  auditCanonical(text, file);
  const parsed: ParsedPost[] = file.posts.map((rawPost, index) => {
    const { handle, id } = auditShape(rawPost, index);
    auditHandle(handle, index);
    const ms = auditSnowflake(id, index);
    return { raw: rawPost, handle, id, snowflakeMs: ms };
  });
  const account = auditOneAccount(parsed);
  auditDistinct(parsed);
  auditChronology(parsed);
  const { earliestMs, latestMs } = auditSpread(parsed);
  const digests = auditDigests(raw);
  return { account, posts: parsed, earliestMs, latestMs, digests };
}

function formatReport(report: AuditReport): string {
  const lines: string[] = [];
  lines.push(`account @${report.account}`);
  lines.push(`posts ${report.posts.length}`);
  for (const post of report.posts) {
    lines.push(`  ${post.raw} minted ${new Date(post.snowflakeMs).toISOString()}`);
  }
  lines.push(
    `window ${new Date(report.earliestMs).toISOString()} .. ${new Date(report.latestMs).toISOString()}`,
  );
  lines.push(`bytes ${report.digests.bytes}`);
  lines.push(`sha256 ${report.digests.sha256}`);
  lines.push(`fnv1a64 ${report.digests.fnv1a64}`);
  lines.push(`crc32 ${report.digests.crc32}`);
  return lines.join("\n");
}

// ---------------------------------------------------------------------
// Self-test: in-memory cases for every layer. Each case is a byte
// string and the layer that must refuse it, or null when it must
// pass. The ids below are real-shaped snowflakes minted minutes
// apart; they are fixtures, not entry posts.
// ---------------------------------------------------------------------

type SelfCase = { name: string; text: string; expectLayer: string | null };

const GOOD_ONE = "https://x.com/SomeBuilder/status/2131922785605992570";
const GOOD_TWO = "https://x.com/SomeBuilder/status/2131923204608541075";

function postsJson(...posts: string[]): string {
  return JSON.stringify({ posts });
}

const SELF_CASES: SelfCase[] = [
  { name: "two good posts pass", text: postsJson(GOOD_ONE, GOOD_TWO), expectLayer: null },
  { name: "one good post passes", text: postsJson(GOOD_ONE), expectLayer: null },
  { name: "empty file refused", text: "", expectLayer: "bytes" },
  { name: "not json refused", text: "posts go here", expectLayer: "json" },
  { name: "array top level refused", text: JSON.stringify([GOOD_ONE]), expectLayer: "json" },
  { name: "extra key refused", text: JSON.stringify({ posts: [GOOD_ONE], note: "hi" }), expectLayer: "json" },
  { name: "zero posts refused", text: postsJson(), expectLayer: "json" },
  {
    name: "five posts refused",
    text: postsJson(GOOD_ONE, GOOD_TWO, GOOD_ONE, GOOD_TWO, GOOD_ONE),
    expectLayer: "json",
  },
  { name: "non-string post refused", text: JSON.stringify({ posts: [42] }), expectLayer: "json" },
  {
    name: "query string refused",
    text: postsJson(`${GOOD_ONE}?s=20&t=abc`),
    expectLayer: "shape",
  },
  { name: "fragment refused", text: postsJson(`${GOOD_ONE}#reply`), expectLayer: "shape" },
  {
    name: "photo suffix refused",
    text: postsJson(`${GOOD_ONE}/photo/1`),
    expectLayer: "shape",
  },
  {
    name: "http scheme refused",
    text: postsJson(GOOD_ONE.replace("https://", "http://")),
    expectLayer: "shape",
  },
  {
    name: "mobile host refused",
    text: postsJson(GOOD_ONE.replace("x.com", "mobile.x.com")),
    expectLayer: "shape",
  },
  {
    name: "twitter host refused",
    text: postsJson(GOOD_ONE.replace("x.com", "twitter.com")),
    expectLayer: "shape",
  },
  {
    name: "trailing slash refused",
    text: postsJson(`${GOOD_ONE}/`),
    expectLayer: "shape",
  },
  {
    name: "pool account refused",
    text: postsJson("https://x.com/makefunai/status/2131922785605992570"),
    expectLayer: "handle",
  },
  {
    name: "placeholder handle refused",
    text: postsJson("https://x.com/handle/status/2131922785605992570"),
    expectLayer: "handle",
  },
  {
    name: "handle with dash refused",
    text: postsJson("https://x.com/some-builder/status/2131922785605992570"),
    expectLayer: "handle",
  },
  {
    name: "two accounts refused",
    text: postsJson(GOOD_ONE, "https://x.com/OtherBuilder/status/2131923204608541075"),
    expectLayer: "handle",
  },
  {
    name: "descending order refused",
    text: postsJson(GOOD_TWO, GOOD_ONE),
    expectLayer: "snowflake",
  },
  {
    name: "same post twice refused",
    text: postsJson(GOOD_ONE, GOOD_ONE),
    expectLayer: "snowflake",
  },
  {
    name: "tiny id refused",
    text: postsJson("https://x.com/SomeBuilder/status/12345"),
    expectLayer: "snowflake",
  },
  {
    name: "leading zero id refused",
    text: postsJson("https://x.com/SomeBuilder/status/02131922785605992570"),
    expectLayer: "snowflake",
  },
  {
    name: "fabricated id refused",
    text: postsJson("https://x.com/SomeBuilder/status/4194304000000000"),
    expectLayer: "snowflake",
  },
];

function runSelftest(): number {
  let failures = 0;
  for (const testCase of SELF_CASES) {
    const raw = Buffer.from(testCase.text, "utf-8");
    try {
      auditPostsFile(raw);
      if (testCase.expectLayer !== null) {
        console.error(`FAIL ${testCase.name}: passed, expected ${testCase.expectLayer} refusal`);
        failures += 1;
      } else {
        console.error(`ok   ${testCase.name}`);
      }
    } catch (err) {
      if (err instanceof AuditError && err.failure.layer === testCase.expectLayer) {
        console.error(`ok   ${testCase.name} (refused at ${err.failure.layer})`);
      } else if (err instanceof AuditError) {
        console.error(
          `FAIL ${testCase.name}: refused at ${err.failure.layer}, expected ${testCase.expectLayer}`,
        );
        failures += 1;
      } else {
        console.error(`FAIL ${testCase.name}: unexpected error ${String(err)}`);
        failures += 1;
      }
    }
  }
  // Digest fixtures: known values pin the hand-written digests.
  const empty = computeDigests(Buffer.alloc(0));
  if (empty.fnv1a64 !== "cbf29ce484222325") {
    console.error(`FAIL fnv1a64 empty fixture: ${empty.fnv1a64}`);
    failures += 1;
  }
  if (empty.crc32 !== "00000000") {
    console.error(`FAIL crc32 empty fixture: ${empty.crc32}`);
    failures += 1;
  }
  const digits = computeDigests(Buffer.from("123456789", "ascii"));
  if (digits.crc32 !== "cbf43926") {
    console.error(`FAIL crc32 check fixture: ${digits.crc32}`);
    failures += 1;
  }
  console.error(
    failures === 0
      ? `selftest: ${SELF_CASES.length} cases + digest fixtures, all ok`
      : `selftest: ${failures} failure(s)`,
  );
  return failures === 0 ? 0 : 1;
}

// ---------------------------------------------------------------------
// Entry point. Reads MAKEFUN_BOT_DIR/POSTS.json, audits it, and
// copies the audited bytes to MAKEFUN_OUTPUT_DIR/POSTS.json. The
// copy is verified by re-reading the written file and comparing
// digests, so what lands in the output is provably what was audited.
// ---------------------------------------------------------------------

function main(argv: string[]): number {
  if (argv.includes("--selftest")) {
    return runSelftest();
  }
  const botDir = process.env.MAKEFUN_BOT_DIR ?? ".";
  const outputDir = process.env.MAKEFUN_OUTPUT_DIR ?? "out";
  const sourcePath = join(botDir, "POSTS.json");
  let raw: Buffer;
  try {
    raw = readFileSync(sourcePath);
  } catch (err) {
    console.error(`cannot read ${sourcePath}: ${(err as Error).message}`);
    return 1;
  }
  let report: AuditReport;
  try {
    report = auditPostsFile(raw);
  } catch (err) {
    if (err instanceof AuditError) {
      console.error(`POSTS.json refused — ${err.message}`);
    } else {
      console.error(`POSTS.json refused — ${String(err)}`);
    }
    return 1;
  }
  console.error(formatReport(report));
  mkdirSync(outputDir, { recursive: true });
  const destPath = join(outputDir, "POSTS.json");
  writeFileSync(destPath, raw);
  const written = readFileSync(destPath);
  const writtenDigests = computeDigests(written);
  if (
    writtenDigests.sha256 !== report.digests.sha256 ||
    writtenDigests.bytes !== report.digests.bytes ||
    !written.equals(raw)
  ) {
    console.error("written copy does not match the audited bytes");
    return 1;
  }
  console.error(`wrote ${destPath} (${writtenDigests.bytes} bytes, sha256 ${writtenDigests.sha256})`);
  return 0;
}

process.exitCode = main(process.argv.slice(2));
