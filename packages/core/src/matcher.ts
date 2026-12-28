/**
 * Linear/Polynomial Glob & Path-Segment Matcher (ZERO ReDoS / ZERO Exponential Backtracking!).
 *
 * Hardened via Pre-GA Red-Team Audit (RT-09, RT-10):
 *  - Supports POSIX character classes (`[[:digit:]]`, `[[:alpha:]]`, etc.) in Git/npm mode.
 *  - Separates Docker (`moby/patternmatcher` Go RE2) character classes where ONLY `^` negates
 *    (`[ !a ]` matches literal `!` or `a`, NOT negated `a`!).
 *  - Dedicated `matchDockerPattern()` modeling upstream `github.com/moby/patternmatcher`
 *    intra-segment doublestar semantics (`**.env` suffix match across `/`, `a**b` across `/`)
 *    in strict polynomial DP (zero ReDoS!).
 */

interface CharClassResult {
  matched: boolean;
  nextIdx: number;
  valid: boolean;
}

function matchPosixClass(name: string, ch: string): boolean {
  const c = ch.charCodeAt(0);
  switch (name) {
    case "digit":
      return c >= 0x30 && c <= 0x39;
    case "alpha":
      return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
    case "alnum":
      return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
    case "lower":
      return c >= 0x61 && c <= 0x7a;
    case "upper":
      return c >= 0x41 && c <= 0x5a;
    case "xdigit":
      return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
    case "space":
      return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\v" || ch === "\f";
    case "blank":
      return ch === " " || ch === "\t";
    case "cntrl":
      return c <= 0x1f || c === 0x7f;
    case "print":
      return c >= 0x20 && c <= 0x7e;
    case "graph":
      return c >= 0x21 && c <= 0x7e;
    case "punct":
      return (
        (c >= 0x21 && c <= 0x2f) ||
        (c >= 0x3a && c <= 0x40) ||
        (c >= 0x5b && c <= 0x60) ||
        (c >= 0x7b && c <= 0x7e)
      );
    default:
      return false;
  }
}

function parseAndMatchCharClass(
  pat: string,
  startIdx: number,
  ch: string,
  dockerMode = false,
): CharClassResult {
  const n = pat.length;
  let i = startIdx + 1;
  if (i >= n) return { matched: false, nextIdx: startIdx + 1, valid: false };

  let negated = false;
  // RT-10: In Docker (moby/patternmatcher -> Go RE2), ONLY '^' negates; '!' is literal!
  if (pat[i] === "^" || (!dockerMode && pat[i] === "!")) {
    negated = true;
    i++;
  }

  let matched = false;
  let first = true;
  const chCode = ch.codePointAt(0) ?? -1;

  while (i < n) {
    if (pat[i] === "]" && !first) {
      return { matched: negated ? !matched : matched, nextIdx: i + 1, valid: true };
    }
    first = false;

    // RT-10: Support POSIX named classes [:digit:], [:alpha:], etc.
    if (pat[i] === "[" && i + 1 < n && pat[i + 1] === ":") {
      const closePosix = pat.indexOf(":]", i + 2);
      if (closePosix !== -1) {
        const clsName = pat.slice(i + 2, closePosix);
        if (matchPosixClass(clsName, ch)) matched = true;
        i = closePosix + 2;
        continue;
      }
    }

    let c1 = pat[i]!;
    if (c1 === "\\" && i + 1 < n) {
      i++;
      c1 = pat[i]!;
    }
    i++;

    if (i + 1 < n && pat[i] === "-" && pat[i + 1] !== "]") {
      i++; // skip '-'
      let c2 = pat[i]!;
      if (c2 === "\\" && i + 1 < n) {
        i++;
        c2 = pat[i]!;
      }
      i++;
      const lo = c1.codePointAt(0) ?? 0;
      const hi = c2.codePointAt(0) ?? 0;
      if (lo <= hi && chCode >= lo && chCode <= hi) {
        matched = true;
      }
    } else if (c1 === ch) {
      matched = true;
    }
  }

  return { matched: false, nextIdx: startIdx + 1, valid: false };
}

/** Detect invalid inverted RE2 char-class ranges like `[z-a]` (Docker rejects at compile time). */
export function hasInvalidDockerCharRange(pat: string): boolean {
  const n = pat.length;
  for (let i = 0; i < n; i++) {
    if (pat[i] === "\\" && i + 1 < n) {
      i++;
      continue;
    }
    if (pat[i] === "[") {
      let j = i + 1;
      if (j < n && pat[j] === "^") j++;
      let first = true;
      while (j < n) {
        if (pat[j] === "]" && !first) break;
        first = false;
        if (pat[j] === "[" && pat[j + 1] === ":") {
          const cp = pat.indexOf(":]", j + 2);
          if (cp !== -1) {
            j = cp + 2;
            continue;
          }
        }
        let c1 = pat[j]!;
        if (c1 === "\\" && j + 1 < n) c1 = pat[++j]!;
        j++;
        if (j + 1 < n && pat[j] === "-" && pat[j + 1] !== "]") {
          j++;
          let c2 = pat[j]!;
          if (c2 === "\\" && j + 1 < n) c2 = pat[++j]!;
          j++;
          if ((c1.codePointAt(0) ?? 0) > (c2.codePointAt(0) ?? 0)) return true;
        }
      }
      i = j;
    }
  }
  return false;
}

/**
 * Matches a single path segment (no '/') against a glob pattern in strict O(|pat| * |text|) time
 * using non-backtracking two-pointer star-fallback (zero ReDoS!).
 */
export function matchSingleSegment(pattern: string, text: string, dockerMode = false): boolean {
  const pLen = pattern.length;
  const tLen = text.length;

  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let starTi = -1;

  while (ti < tLen) {
    if (pi < pLen) {
      const pc = pattern[pi]!;
      if (pc === "*") {
        while (pi < pLen && pattern[pi] === "*") pi++;
        starPi = pi;
        starTi = ti;
        continue;
      }
      if (pc === "?") {
        pi++;
        ti++;
        continue;
      }
      if (pc === "\\") {
        if (pi + 1 < pLen && pattern[pi + 1] === text[ti]) {
          pi += 2;
          ti++;
          continue;
        }
      } else if (pc === "[") {
        const res = parseAndMatchCharClass(pattern, pi, text[ti]!, dockerMode);
        if (res.valid) {
          if (res.matched) {
            pi = res.nextIdx;
            ti++;
            continue;
          }
        } else if (text[ti] === "[") {
          pi++;
          ti++;
          continue;
        }
      } else if (pc === text[ti]) {
        pi++;
        ti++;
        continue;
      }
    }

    if (starPi !== -1) {
      pi = starPi;
      starTi++;
      ti = starTi;
      continue;
    }
    return false;
  }

  while (pi < pLen && pattern[pi] === "*") pi++;
  return pi === pLen;
}

/**
 * Matches a sequence of pattern segments (supporting `**` matching 0..N segments)
 * against a sequence of path segments using O(|patSegs| * |pathSegs|) iterative DP.
 */
export function matchSegmentSequence(
  patSegs: readonly string[],
  pathSegs: readonly string[],
  dockerMode = false,
): boolean {
  const m = patSegs.length;
  const n = pathSegs.length;
  let dp = new Uint8Array(n + 1);
  dp[0] = 1;

  for (let i = 1; i <= m; i++) {
    const seg = patSegs[i - 1]!;
    const next = new Uint8Array(n + 1);
    if (seg === "**") {
      next[0] = dp[0]!;
      for (let j = 1; j <= n; j++) {
        next[j] = dp[j]! || next[j - 1]! ? 1 : 0;
      }
    } else {
      for (let j = 1; j <= n; j++) {
        if (dp[j - 1] && matchSingleSegment(seg, pathSegs[j - 1]!, dockerMode)) {
          next[j] = 1;
        }
      }
    }
    dp = next;
  }
  return dp[n] === 1;
}

// RT-09 & RT-10: Dedicated Docker `moby/patternmatcher` full-path matcher (iterative polynomial DP, zero ReDoS!).
// Models upstream github.com/moby/patternmatcher/patternmatcher.go:
//  - `**/` -> optional directory prefix `(.*\/)?` (zero or more segments)
//  - `**` (not followed by `/`) -> `.*` (matches any chars INCLUDING `/`, e.g. `**.env`, `a**b`)
//  - `*` -> `[^/]*`, `?` -> `[^/]`, `[...]` -> Go RE2 char class (only `^` negates)
type DockerTok =
  | { kind: "lit"; ch: string }
  | { kind: "any_non_slash" } // ?
  | { kind: "star_non_slash" } // *
  | { kind: "star_any" } // ** (not followed by /) -> .*
  | { kind: "star_dir_opt" } // **/ -> (.*/)?
  | { kind: "char_class"; raw: string; startIdx: number };

function tokenizeDockerPattern(pattern: string): DockerTok[] {
  const toks: DockerTok[] = [];
  const n = pattern.length;
  let i = 0;
  while (i < n) {
    const ch = pattern[i]!;
    if (ch === "*") {
      if (i + 1 < n && pattern[i + 1] === "*") {
        while (i < n && pattern[i] === "*") i++;
        if (i < n && pattern[i] === "/") {
          i++; // consume '/'
          toks.push({ kind: "star_dir_opt" });
        } else {
          toks.push({ kind: "star_any" });
        }
        continue;
      }
      toks.push({ kind: "star_non_slash" });
      i++;
      continue;
    }
    if (ch === "?") {
      toks.push({ kind: "any_non_slash" });
      i++;
      continue;
    }
    if (ch === "\\" && i + 1 < n) {
      toks.push({ kind: "lit", ch: pattern[i + 1]! });
      i += 2;
      continue;
    }
    if (ch === "[") {
      // Find closing ']'
      const probe = parseAndMatchCharClass(pattern, i, "a", true);
      if (probe.valid) {
        toks.push({ kind: "char_class", raw: pattern, startIdx: i });
        i = probe.nextIdx;
        continue;
      }
    }
    toks.push({ kind: "lit", ch });
    i++;
  }
  return toks;
}

export function matchDockerFullPath(pattern: string, cleanedPath: string): boolean {
  const toks = tokenizeDockerPattern(pattern);
  const m = toks.length;
  const n = cleanedPath.length;

  // dp[j] = whether toks[0..i-1] matches cleanedPath[0..j-1]
  let dp = new Uint8Array(n + 1);
  dp[0] = 1;

  for (let i = 1; i <= m; i++) {
    const tok = toks[i - 1]!;
    const next = new Uint8Array(n + 1);

    if (tok.kind === "star_any") {
      // Matches 0 or more of ANY character (including '/')
      let seen = false;
      for (let j = 0; j <= n; j++) {
        if (dp[j]) seen = true;
        if (seen) next[j] = 1;
      }
    } else if (tok.kind === "star_non_slash") {
      // Matches 0 or more non-'/' characters
      for (let j = 0; j <= n; j++) {
        if (dp[j]) next[j] = 1;
        else if (j > 0 && next[j - 1] && cleanedPath[j - 1] !== "/") next[j] = 1;
      }
    } else if (tok.kind === "star_dir_opt") {
      // Matches "" OR "<anything>/" (zero or more directory segments ending in '/')
      let seen = false;
      for (let j = 0; j <= n; j++) {
        if (dp[j]) {
          next[j] = 1; // 0 segments
          seen = true;
        }
        if (seen && j > 0 && cleanedPath[j - 1] === "/") {
          next[j] = 1;
        }
      }
    } else if (tok.kind === "any_non_slash") {
      for (let j = 1; j <= n; j++) {
        if (dp[j - 1] && cleanedPath[j - 1] !== "/") next[j] = 1;
      }
    } else if (tok.kind === "lit") {
      for (let j = 1; j <= n; j++) {
        if (dp[j - 1] && cleanedPath[j - 1] === tok.ch) next[j] = 1;
      }
    } else if (tok.kind === "char_class") {
      for (let j = 1; j <= n; j++) {
        const ch = cleanedPath[j - 1]!;
        if (dp[j - 1] && ch !== "/" && parseAndMatchCharClass(tok.raw, tok.startIdx, ch, true).matched) {
          next[j] = 1;
        }
      }
    }

    dp = next;
  }

  return dp[n] === 1;
}

/**
 * POSIX `path.Clean` equivalent matching Go `filepath.Clean` / `path.Clean`
 * used by Docker's `github.com/moby/patternmatcher`.
 */
export function cleanPosixPath(raw: string): string {
  if (raw === "") return ".";
  const rooted = raw.startsWith("/");
  const parts = raw.split("/");
  const out: string[] = [];
  for (const part of parts) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (out.length > 0 && out[out.length - 1] !== "..") {
        out.pop();
      } else if (!rooted) {
        out.push("..");
      }
    } else {
      out.push(part);
    }
  }
  const joined = (rooted ? "/" : "") + out.join("/");
  return joined === "" ? (rooted ? "/" : ".") : joined;
}

/** Normalize a relative repo path to clean POSIX form without leading './' or '/'. */
export function normalizeRelativePath(raw: string): string {
  let s = raw.replace(/^\/+/, "").replace(/\/+$/, "");
  while (s.startsWith("./")) s = s.slice(2);
  const parts = s.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  return parts.join("/");
}

/** Extract concrete representative literal from a glob pattern segment for counterfactual synthesis. */
export function materializeSegment(seg: string): string {
  if (seg === "**") return "nested";
  if (seg === "*") return "file";
  let out = "";
  let i = 0;
  while (i < seg.length) {
    const ch = seg[i]!;
    if (ch === "\\" && i + 1 < seg.length) {
      out += seg[i + 1]!;
      i += 2;
      continue;
    }
    if (ch === "*") {
      out += "app";
      i++;
      continue;
    }
    if (ch === "?") {
      out += "a";
      i++;
      continue;
    }
    if (ch === "[") {
      const close = seg.indexOf("]", i + 1);
      if (close > i + 1) {
        const body = seg.slice(i + 1, close);
        if (body.startsWith("[:")) {
          const endPosix = seg.indexOf(":]", i + 2);
          if (endPosix !== -1 && seg[endPosix + 2] === "]") {
            const cls = seg.slice(i + 3, endPosix);
            out += cls === "digit" ? "5" : cls === "upper" ? "A" : "a";
            i = endPosix + 3;
            continue;
          }
        }
        if (body.startsWith("!") || body.startsWith("^")) {
          const candidates = ["z", "a", "0", "_"];
          const chosen = candidates.find((c) => !body.includes(c)) ?? "x";
          out += chosen;
        } else {
          out += body[0] === "\\" && body.length > 1 ? body[1]! : body[0]!;
        }
        i = close + 1;
        continue;
      }
    }
    out += ch;
    i++;
  }
  return out || "item";
}
