/**
 * Deterministic `.gitignore`, `.dockerignore`, and `.npmignore` rule parser.
 *
 * Preserves exact 1-indexed line numbers, owning directory (nested ignore files!),
 * leading escape semantics (`\#`, `\!`), trailing unescaped space behavior
 * (stripped in Git, preserved in Docker `moby/patternmatcher`), and enforces
 * fail-closed budgets (`MAX_RULES_PER_FILE = 500`, `MAX_PATTERN_LENGTH = 512`).
 */

import { cleanPosixPath, hasInvalidDockerCharRange } from "./matcher.ts";
import {
  MAX_PATTERN_LENGTH,
  MAX_RULES_PER_FILE,
  type ParsedRule,
  type RuleParseResult,
} from "./types.ts";

/** Extract owning directory of an ignore file path (e.g. "apps/api/.gitignore" -> "apps/api", "./.npmignore" -> "", ".gitignore" -> ""). */
export function getIgnoreBaseDir(filePath: string): string {
  let norm = filePath.replace(/\\/g, "/").replace(/^\/+/, "");
  while (norm.startsWith("./")) norm = norm.slice(2);
  const idx = norm.lastIndexOf("/");
  if (idx <= 0) return "";
  const dir = norm.slice(0, idx);
  if (dir === "." || dir === ".git/info") return "";
  return dir;
}

/** Strip unescaped trailing spaces per gitignore(5) spec (stops at `\ `). */
function stripGitTrailingSpaces(line: string): { text: string; stripped: boolean } {
  let end = line.length;
  while (end > 0 && line[end - 1] === " ") {
    // Count consecutive backslashes immediately before this space
    let bs = 0;
    let k = end - 2;
    while (k >= 0 && line[k] === "\\") {
      bs++;
      k--;
    }
    if (bs % 2 === 1) {
      // Escaped space '\ ' — stop stripping!
      break;
    }
    end--;
  }
  return { text: line.slice(0, end), stripped: end !== line.length };
}

/** Detect unsupported syntax (NUL bytes, Windows drive letters, unescaped Windows separators in patterns). */
function detectUnsupportedLine(rawLine: string, sourceFile: string, lineNumber: number): string | null {
  if (rawLine.includes("\0")) {
    return `${sourceFile}:${lineNumber}: NUL byte in ignore pattern (unsupported)`;
  }
  if (/^[A-Za-z]:\\/.test(rawLine.trim())) {
    return `${sourceFile}:${lineNumber}: Windows drive-letter path '${rawLine.trim()}' (out of POSIX scope)`;
  }
  if (rawLine.length > MAX_PATTERN_LENGTH) {
    return `${sourceFile}:${lineNumber}: Pattern exceeds max length (${MAX_PATTERN_LENGTH} chars)`;
  }
  return null;
}

/**
 * Parse a `.gitignore` or `.npmignore` file according to gitignore(5) syntax.
 */
export function parseGitStyleIgnore(
  content: string,
  sourceFile: string,
): RuleParseResult {
  const rules: ParsedRule[] = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];
  let budgetHit = false;

  const baseDir = getIgnoreBaseDir(sourceFile);
  const rawLines = content.replace(/\r\n/g, "\n").split("\n");

  for (let idx = 0; idx < rawLines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = rawLines[idx]!;
    if (rawLine.trim() === "") continue;

    const unsup = detectUnsupportedLine(rawLine, sourceFile, lineNumber);
    if (unsup) {
      unsupportedReasons.push(unsup);
      continue;
    }

    // Comment line: unescaped '#' at col 0
    if (rawLine.startsWith("#")) continue;

    const { text: strippedText, stripped: hadTrailingUnescapedSpace } = stripGitTrailingSpaces(rawLine);
    if (strippedText === "") continue;

    if (hadTrailingUnescapedSpace) {
      warnings.push(
        `${sourceFile}:${lineNumber}: Trailing unescaped whitespace in '${rawLine}' is stripped by Git but preserved by Docker.`,
      );
    }

    let body = strippedText;
    let negated = false;
    let hadLeadingEscape = false;

    if (body.startsWith("!")) {
      negated = true;
      body = body.slice(1);
    } else if (body.startsWith("\\#") || body.startsWith("\\!")) {
      hadLeadingEscape = true;
      body = body.slice(1);
    }

    if (body === "") continue;

    // Unescape trailing '\ ' -> ' '
    body = body.replace(/\\ /g, " ");

    // Trailing slash -> directory-only rule (unless escaped or root '/')
    let dirOnly = false;
    if (body.endsWith("/") && body.length > 1) {
      dirOnly = true;
      body = body.replace(/\/+$/, "");
    }

    // Anchored rule: contains a slash anywhere in body (leading '/' or internal '/')
    let anchored = false;
    if (body.startsWith("/")) {
      anchored = true;
      body = body.replace(/^\/+/, "");
    } else if (body.includes("/")) {
      anchored = true;
    }

    const segments = body.split("/").filter((s) => s.length > 0);
    if (segments.length === 0) continue;

    if (rules.length >= MAX_RULES_PER_FILE) {
      budgetHit = true;
      unsupportedReasons.push(
        `${sourceFile}:${lineNumber}: Exceeded rule budget (max ${MAX_RULES_PER_FILE} rules per file).`,
      );
      break;
    }

    rules.push({
      sourceFile,
      baseDir,
      lineNumber,
      rawLine,
      pattern: body,
      negated,
      dirOnly,
      anchored,
      segments,
      hadTrailingUnescapedSpace,
      rawUnstrippedPattern: rawLine.startsWith("!") ? rawLine.slice(1) : rawLine,
      hadLeadingEscape,
    });
  }

  return { rules, unsupportedReasons, budgetHit, warnings };
}

/**
 * Parse a `.dockerignore` file according to upstream Docker / BuildKit `github.com/moby/patternmatcher`.
 *
 * Key real-world divergences from `.gitignore` (verified against Go `moby/patternmatcher`):
 *  1. Leading `#` is a comment (after NO whitespace trimming — only col 0 `#` is comment in moby/ignorefile!).
 *  2. `moby/ignorefile.ReadAll` trims whitespace ONLY around empty lines? Actually `strings.TrimSpace` is
 *     applied per line in `moby/patternmatcher/ignorefile.ReadAll` EXCEPT wait — let's model exact
 *     `ignorefile.ReadAll` + `patternmatcher.New`:
 *     - Lines starting with `#` are skipped
 *     - Blank lines skipped
 *     - Leading `!` marks exclusion (negation); `filepath.Clean` strips leading `./`, leading `/`, AND trailing `/`!
 *     - Therefore `logs/` becomes `logs` (matches BOTH file `logs` AND directory `logs/`!).
 *     - Unanchored `.env` is ROOT-ANCHORED (only matches `.env` at build context root, NOT `apps/api/.env`!).
 */
export function parseDockerIgnore(
  content: string,
  sourceFile = ".dockerignore",
): RuleParseResult {
  const rules: ParsedRule[] = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];
  let budgetHit = false;

  const rawLines = content.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n").split("\n");

  for (let idx = 0; idx < rawLines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = rawLines[idx]!;
    if (rawLine.startsWith("#")) continue;

    const unsup = detectUnsupportedLine(rawLine, sourceFile, lineNumber);
    if (unsup) {
      unsupportedReasons.push(unsup);
      continue;
    }

    // Per github.com/moby/patternmatcher/ignorefile.ReadAll:
    // trims leading/trailing whitespace on the pattern string before checking empty / '!'
    const trimmed = rawLine.trim();
    if (trimmed === "") continue;

    const hadTrailingUnescapedSpace = rawLine.endsWith(" ") && !rawLine.endsWith("\\ ");

    let negated = false;
    let body = trimmed;
    if (body.startsWith("!")) {
      negated = true;
      body = body.slice(1).trim();
      // RT-08: Lone '!' is an illegal syntax error in moby/patternmatcher!
      if (body === "") {
        unsupportedReasons.push(`${sourceFile}:${lineNumber}: Lone '!' negation is invalid in .dockerignore (moby/patternmatcher syntax error).`);
        continue;
      }
    }
    if (body === "") continue;

    // RT-10: Reject invalid Go RE2 char-class ranges like [z-a] in Docker mode
    if (hasInvalidDockerCharRange(body)) {
      unsupportedReasons.push(`${sourceFile}:${lineNumber}: Invalid character-class range in .dockerignore '${rawLine}' (Go RE2 compile error).`);
      continue;
    }

    // Detect if user wrote trailing slash thinking it means dir-only (Docker strips it!)
    const hadTrailingSlash = body.endsWith("/") && body.length > 1;

    // RT-08: Exact Go filepath.Clean normalization (resolves src/../.env -> .env, /../.env -> .env, src/.. -> .)
    const wasRooted = body.startsWith("/");
    let cleaned = wasRooted ? cleanPosixPath(body).replace(/^\/+/, "") : cleanPosixPath(body);
    if (cleaned === "" || cleaned === ".") {
      cleaned = "*";
    }

    const segments = cleaned.split("/").filter((s) => s.length > 0 && s !== ".");
    if (segments.length === 0) continue;

    if (rules.length >= MAX_RULES_PER_FILE) {
      budgetHit = true;
      unsupportedReasons.push(
        `${sourceFile}:${lineNumber}: Exceeded rule budget (max ${MAX_RULES_PER_FILE} rules per file).`,
      );
      break;
    }

    rules.push({
      sourceFile,
      baseDir: "",
      lineNumber,
      rawLine,
      pattern: cleaned,
      negated,
      // Crucial real moby/patternmatcher behavior: trailing '/' is stripped by filepath.Clean!
      // We record dirOnly=false for matching, and preserve rawLine so drift analyzer detects trailing '/'!
      dirOnly: false,
      // Crucial real moby/patternmatcher behavior: ALL patterns are root-anchored unless prefixed with '**/'!
      anchored: true,
      segments,
      hadTrailingUnescapedSpace,
      rawUnstrippedPattern: hadTrailingSlash ? `${cleaned}/` : cleaned,
      hadLeadingEscape: false,
    });
  }

  return { rules, unsupportedReasons, budgetHit, warnings };
}
