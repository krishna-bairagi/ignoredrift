/**
 * Exact 3-Engine Repository Ignore & Packaging Evaluators (Hardened via Pre-GA Red-Team Audit RT-07..RT-13):
 *
 *  1. Git (.gitignore + nested **\/.gitignore + .git/info/exclude)
 *     - Exact ancestor directory pruning (parent exclusion halts descent -> child !negation is DEAD!)
 *     - RT-07: Trailing `/**` (`build/**`) matches strictly INSIDE `build/`, NOT `build` itself!
 *  2. Docker / BuildKit (.dockerignore -> github.com/moby/patternmatcher MatchesOrParentMatches)
 *     - RT-08/RT-09/RT-10: Exact filepath.Clean, intra-segment `**` (`**.env`, `a**b`), Go RE2 `[!a]` literal `!`
 *  3. npm (`npm pack --dry-run --json --ignore-scripts` -> npm-packlist / ignore-walk)
 *     - RT-11/RT-12/RT-13: Normalized `getIgnoreBaseDir()`, sorted `npmignores` depth-ascending,
 *       nested `.gitignore` + `.npmignore` with ancestor pruning inside `package.json "files"`,
 *       unanchored `package.json "files"` matching at any depth, and exact `npm-packlist` builtins!
 */

import {
  cleanPosixPath,
  matchDockerFullPath,
  matchSegmentSequence,
  matchSingleSegment,
  normalizeRelativePath,
} from "./matcher.ts";
import { getIgnoreBaseDir, parseDockerIgnore, parseGitStyleIgnore } from "./parser.ts";
import {
  MAX_TOTAL_RULES,
  type IgnorePolicyBundle,
  type PackageJsonManifest,
  type ParsedRule,
  type SurfaceDecision,
} from "./types.ts";

export interface CompiledPolicySet {
  gitRules: ParsedRule[];
  dockerRules: ParsedRule[] | null;
  npmRuleScopes: Map<string, { rules: ParsedRule[]; source: "npmignore" | "gitignore_fallback" }>;
  hasNpmSurface: boolean;
  rootNpmIgnoreShadowedGitIgnore: boolean;
  packageJson: PackageJsonManifest | null;
  unsupportedReasons: string[];
  budgetHit: boolean;
  warnings: string[];
  totalRulesParsed: number;
}

function dirDepth(baseDir: string): number {
  return baseDir === "" ? 0 : baseDir.split("/").length;
}

/** Compile an IgnorePolicyBundle into deterministic per-engine rule sets. */
export function compilePolicyBundle(bundle: IgnorePolicyBundle): CompiledPolicySet {
  const unsupportedReasons: string[] = [...(bundle.scanUnsupportedReasons ?? [])];
  const warnings: string[] = [];
  let budgetHit = false;
  let totalRulesParsed = 0;

  const gitRules: ParsedRule[] = [];
  const gitByDir = new Map<string, ParsedRule[]>();

  if (bundle.gitInfoExclude && bundle.gitInfoExclude.trim().length > 0) {
    const res = parseGitStyleIgnore(bundle.gitInfoExclude, ".git/info/exclude");
    gitRules.push(...res.rules);
    totalRulesParsed += res.rules.length;
    unsupportedReasons.push(...res.unsupportedReasons);
    warnings.push(...res.warnings);
    if (res.budgetHit) budgetHit = true;
  }

  // Sort gitignores by normalized baseDir depth ascending (root "" first, then deeper)
  const sortedGitignores = [...bundle.gitignores].sort((a, b) => {
    const da = dirDepth(getIgnoreBaseDir(a.path));
    const db = dirDepth(getIgnoreBaseDir(b.path));
    return da !== db ? da - db : a.path.localeCompare(b.path);
  });

  for (const gi of sortedGitignores) {
    const res = parseGitStyleIgnore(gi.content, gi.path);
    gitRules.push(...res.rules);
    totalRulesParsed += res.rules.length;
    unsupportedReasons.push(...res.unsupportedReasons);
    warnings.push(...res.warnings);
    if (res.budgetHit) budgetHit = true;

    // RT-13: Always use normalized getIgnoreBaseDir(gi.path)!
    const dir = getIgnoreBaseDir(gi.path);
    const existing = gitByDir.get(dir) ?? [];
    existing.push(...res.rules);
    gitByDir.set(dir, existing);
  }

  let dockerRules: ParsedRule[] | null = null;
  if (bundle.dockerignore !== undefined && bundle.dockerignore !== null) {
    const res = parseDockerIgnore(bundle.dockerignore.content, bundle.dockerignore.path || ".dockerignore");
    dockerRules = res.rules;
    totalRulesParsed += res.rules.length;
    unsupportedReasons.push(...res.unsupportedReasons);
    warnings.push(...res.warnings);
    if (res.budgetHit) budgetHit = true;
  }

  // RT-11 & RT-13: Sort npmignores by normalized baseDir depth ascending and use getIgnoreBaseDir!
  const sortedNpmignores = [...(bundle.npmignores ?? [])].sort((a, b) => {
    const da = dirDepth(getIgnoreBaseDir(a.path));
    const db = dirDepth(getIgnoreBaseDir(b.path));
    return da !== db ? da - db : a.path.localeCompare(b.path);
  });

  const hasNpmSurface =
    sortedNpmignores.length > 0 || (bundle.packageJson !== undefined && bundle.packageJson !== null);
  const npmRuleScopes = new Map<string, { rules: ParsedRule[]; source: "npmignore" | "gitignore_fallback" }>();
  const npmByDir = new Map<string, ParsedRule[]>();

  for (const ni of sortedNpmignores) {
    const res = parseGitStyleIgnore(ni.content, ni.path);
    totalRulesParsed += res.rules.length;
    unsupportedReasons.push(...res.unsupportedReasons);
    warnings.push(...res.warnings);
    if (res.budgetHit) budgetHit = true;

    const dir = getIgnoreBaseDir(ni.path);
    const existing = npmByDir.get(dir) ?? [];
    existing.push(...res.rules);
    npmByDir.set(dir, existing);
  }

  let rootNpmIgnoreShadowedGitIgnore = false;
  if (hasNpmSurface) {
    const allDirs = new Set<string>([...gitByDir.keys(), ...npmByDir.keys()]);
    for (const dir of allDirs) {
      if (npmByDir.has(dir)) {
        // Even an empty 0-byte .npmignore shadows .gitignore in the same directory!
        npmRuleScopes.set(dir, { rules: npmByDir.get(dir)!, source: "npmignore" });
        if (dir === "" && (gitByDir.get("")?.length ?? 0) > 0) {
          rootNpmIgnoreShadowedGitIgnore = true;
        }
      } else if (gitByDir.has(dir)) {
        npmRuleScopes.set(dir, { rules: gitByDir.get(dir)!, source: "gitignore_fallback" });
      }
    }
  }

  if (totalRulesParsed > MAX_TOTAL_RULES) {
    budgetHit = true;
    unsupportedReasons.push(
      `Total rules across bundle (${totalRulesParsed}) exceeds fail-closed budget (${MAX_TOTAL_RULES}).`,
    );
  }

  return {
    gitRules,
    dockerRules,
    npmRuleScopes,
    hasNpmSurface,
    rootNpmIgnoreShadowedGitIgnore,
    packageJson: bundle.packageJson ?? null,
    unsupportedReasons,
    budgetHit,
    warnings,
    totalRulesParsed,
  };
}

/** Check whether a single gitignore-style rule matches `(relPath, isDir)` relative to repo root. */
export function matchGitRule(rule: ParsedRule, repoRelPath: string, isDir: boolean): boolean {
  if (rule.dirOnly && !isDir) return false;

  let subPath = repoRelPath;
  if (rule.baseDir !== "") {
    const prefix = rule.baseDir + "/";
    if (!repoRelPath.startsWith(prefix)) return false;
    subPath = repoRelPath.slice(prefix.length);
  }
  if (subPath === "") return false;

  const pathSegs = subPath.split("/");
  const patSegs = rule.segments;

  // RT-07: Per gitignore(5), trailing `/**` (`build/**`) matches everything INSIDE `build/`,
  // NEVER `build` itself! Requiring strictly more segments than the prefix before trailing `**`
  // prevents false ancestor pruning on `build/**\n!build/keep.txt`!
  const hasTrailingGlobstar = patSegs.length >= 2 && patSegs[patSegs.length - 1] === "**";
  if (hasTrailingGlobstar) {
    const prefixSegs = patSegs.slice(0, -1);
    // Count non-'**' mandatory segments in prefix
    const minPrefixLen = prefixSegs.filter((s) => s !== "**").length;
    if (pathSegs.length <= minPrefixLen) return false;
    // Must match prefix on some strict prefix of pathSegs (leaving >= 1 segment inside!)
    for (let split = 1; split < pathSegs.length; split++) {
      if (matchSegmentSequence(prefixSegs, pathSegs.slice(0, split))) return true;
    }
    return false;
  }

  if (!rule.anchored) {
    if (patSegs.length === 1) {
      const seg = patSegs[0]!;
      if (seg === "**") return true;
      return matchSingleSegment(seg, pathSegs[pathSegs.length - 1]!);
    }
    return matchSegmentSequence(["**", ...patSegs], pathSegs);
  }

  return matchSegmentSequence(patSegs, pathSegs);
}

function evalGitDirect(
  rules: readonly ParsedRule[],
  normPath: string,
  isDir: boolean,
): { ignored: boolean; winningRule?: ParsedRule } {
  let ignored = false;
  let winningRule: ParsedRule | undefined;
  for (const r of rules) {
    if (matchGitRule(r, normPath, isDir)) {
      ignored = !r.negated;
      winningRule = r;
    }
  }
  return { ignored, winningRule };
}

/**
 * 1. Exact Git Evaluator (`.gitignore` + nested `.gitignore` + `.git/info/exclude`).
 */
export function evalGitIgnore(
  compiled: CompiledPolicySet,
  rawPath: string,
  isDir = false,
): SurfaceDecision {
  const normPath = normalizeRelativePath(rawPath);
  if (normPath === "") {
    return { surface: "git", ignored: false, verdict: "SHIPPED", reason: "Repository root" };
  }

  const segs = normPath.split("/");
  for (let depth = 1; depth < segs.length; depth++) {
    const ancestorDir = segs.slice(0, depth).join("/");
    const ancRes = evalGitDirect(compiled.gitRules, ancestorDir, true);
    if (ancRes.ignored && ancRes.winningRule) {
      return {
        surface: "git",
        ignored: true,
        verdict: "IGNORED",
        winningRule: {
          sourceFile: ancRes.winningRule.sourceFile,
          lineNumber: ancRes.winningRule.lineNumber,
          rawLine: ancRes.winningRule.rawLine,
        },
        parentPrunedBy: {
          prunedDir: ancestorDir,
          sourceFile: ancRes.winningRule.sourceFile,
          lineNumber: ancRes.winningRule.lineNumber,
          rawLine: ancRes.winningRule.rawLine,
        },
        reason: `Parent directory '${ancestorDir}/' pruned by ${ancRes.winningRule.sourceFile}:${ancRes.winningRule.lineNumber} ('${ancRes.winningRule.rawLine}')`,
      };
    }
  }

  const direct = evalGitDirect(compiled.gitRules, normPath, isDir);
  if (direct.winningRule) {
    return {
      surface: "git",
      ignored: direct.ignored,
      verdict: direct.ignored ? "IGNORED" : "SHIPPED",
      winningRule: {
        sourceFile: direct.winningRule.sourceFile,
        lineNumber: direct.winningRule.lineNumber,
        rawLine: direct.winningRule.rawLine,
      },
      reason: direct.ignored
        ? `Ignored by ${direct.winningRule.sourceFile}:${direct.winningRule.lineNumber} ('${direct.winningRule.rawLine}')`
        : `Re-included by ${direct.winningRule.sourceFile}:${direct.winningRule.lineNumber} ('${direct.winningRule.rawLine}')`,
    };
  }

  return {
    surface: "git",
    ignored: false,
    verdict: "SHIPPED",
    reason: "No matching .gitignore rule (tracked/included)",
  };
}

/**
 * Check if a single Docker `moby/patternmatcher` rule matches a cleaned path OR any parent prefix.
 * RT-09 & RT-10: Uses `matchDockerFullPath()` modeling exact `moby/patternmatcher` `**` and Go RE2 char classes!
 */
function matchDockerRule(rule: ParsedRule, normPath: string): boolean {
  const cleaned = cleanPosixPath(normPath);
  if (cleaned === "." || cleaned === "") return false;
  if (matchDockerFullPath(rule.pattern, cleaned)) return true;

  const segs = cleaned.split("/");
  for (let len = 1; len < segs.length; len++) {
    const prefix = segs.slice(0, len).join("/");
    if (matchDockerFullPath(rule.pattern, prefix)) return true;
  }
  return false;
}

/**
 * 2. Exact Docker / BuildKit Evaluator (`github.com/moby/patternmatcher` `MatchesOrParentMatches`).
 */
export function evalDockerIgnore(
  compiled: CompiledPolicySet,
  rawPath: string,
): SurfaceDecision | null {
  if (compiled.dockerRules === null) return null;
  const normPath = normalizeRelativePath(rawPath);
  if (normPath === "") {
    return { surface: "docker", ignored: false, verdict: "SHIPPED", reason: "Build context root" };
  }

  let ignored = false;
  let winningRule: ParsedRule | undefined;

  for (const r of compiled.dockerRules) {
    if (matchDockerRule(r, normPath)) {
      ignored = !r.negated;
      winningRule = r;
    }
  }

  if (winningRule) {
    return {
      surface: "docker",
      ignored,
      verdict: ignored ? "IGNORED" : "SHIPPED",
      winningRule: {
        sourceFile: winningRule.sourceFile,
        lineNumber: winningRule.lineNumber,
        rawLine: winningRule.rawLine,
      },
      reason: ignored
        ? `Excluded from Docker context by ${winningRule.sourceFile}:${winningRule.lineNumber} ('${winningRule.rawLine}')`
        : `Re-included in Docker context by ${winningRule.sourceFile}:${winningRule.lineNumber} ('${winningRule.rawLine}')`,
    };
  }

  return {
    surface: "docker",
    ignored: false,
    verdict: "SHIPPED",
    reason: "No matching .dockerignore rule (SHIPPED into Docker build context)",
  };
}

/** RT-13: Aligned with real `npm-packlist/lib/index.js` always-ignored & default-ignored patterns! */
function isNpmAlwaysIgnored(normPath: string): string | null {
  const segs = normPath.split("/");
  const base = segs[segs.length - 1]!;
  if (segs.includes(".git") || segs.includes(".hg") || segs.includes(".svn") || segs.includes("CVS")) {
    return "npm always-ignored VCS directory";
  }
  if (segs[0] === "node_modules") {
    return "npm always-ignored node_modules/";
  }
  if (segs[0] === "archived-packages") {
    return "npm always-ignored archived-packages/";
  }
  if (normPath === "build/config.gypi") {
    return "npm always-ignored build/config.gypi";
  }
  if (
    base === ".npmrc" ||
    base === ".gitignore" ||
    base === ".npmignore" ||
    base === ".DS_Store" ||
    base === ".lock-wscript" ||
    base.startsWith(".wafpickle-") ||
    base.startsWith("._") ||
    base.endsWith(".orig") ||
    base.startsWith("npm-debug.log") ||
    (base.startsWith(".") && base.endsWith(".swp"))
  ) {
    return `npm always-ignored file ('${base}')`;
  }
  if (
    normPath === "package-lock.json" ||
    normPath === "npm-shrinkwrap.json" ||
    normPath === "yarn.lock" ||
    normPath === "pnpm-lock.yaml" ||
    normPath === "bun.lockb"
  ) {
    return `npm default-ignored lockfile ('${normPath}')`;
  }
  return null;
}

/** RT-13: Aligned with real `npm-packlist/lib/index.js` always-included root files (NO CHANGELOG, includes COPYING & browser!). */
function isNpmAlwaysIncluded(normPath: string, pkg: PackageJsonManifest | null): string | null {
  if (normPath === "package.json") return "npm always-included package.json";
  const lower = normPath.toLowerCase();
  if (!normPath.includes("/")) {
    if (/^readme(\..+)?$/i.test(lower)) return "npm always-included README";
    if (/^licen[cs]e(\..+)?$/i.test(lower)) return "npm always-included LICENSE";
    if (/^copying(\..+)?$/i.test(lower)) return "npm always-included COPYING";
  }
  if (pkg) {
    if (typeof pkg.main === "string" && normalizeRelativePath(pkg.main) === normPath) {
      return "npm always-included package.json main";
    }
    if (typeof pkg.browser === "string" && normalizeRelativePath(pkg.browser) === normPath) {
      return "npm always-included package.json browser";
    }
    if (pkg.browser && typeof pkg.browser === "object") {
      for (const target of Object.values(pkg.browser)) {
        if (typeof target === "string" && normalizeRelativePath(target) === normPath) {
          return "npm always-included package.json browser";
        }
      }
    }
    if (typeof pkg.bin === "string" && normalizeRelativePath(pkg.bin) === normPath) {
      return "npm always-included package.json bin";
    }
    if (pkg.bin && typeof pkg.bin === "object") {
      for (const target of Object.values(pkg.bin)) {
        if (typeof target === "string" && normalizeRelativePath(target) === normPath) {
          return "npm always-included package.json bin";
        }
      }
    }
  }
  return null;
}

/**
 * RT-12: Exact `npm-packlist` `package.json "files"` allowlist semantics:
 *  - Unanchored patterns (no `/` before end, e.g. `"*.env"`, `"!secret.env"`) match basenames at ANY depth!
 *  - Anchored directory entries (`"dist"`, `"dist/"`, `"dist/*"`) recursively include children!
 */
function matchesPackageFilesAllowlist(normPath: string, isDir: boolean, filesArr: readonly string[]): boolean {
  let included = false;
  const pathSegs = normPath.split("/");

  for (const rawEntry of filesArr) {
    const trimmed = rawEntry.trim();
    if (!trimmed) continue;
    const neg = trimmed.startsWith("!");
    let body = neg ? trimmed.slice(1) : trimmed;
    const hadLeadingSlash = body.startsWith("/");
    body = body.replace(/^\/+/, "").replace(/^\.\//, "");
    const dirOnly = body.endsWith("/");
    body = body.replace(/\/+$/, "");
    if (!body) continue;

    // In npm-packlist: `dir/*` expands to include contents inside `dir/`
    const anchored = hadLeadingSlash || body.includes("/");
    const patSegs = body.split("/").filter(Boolean);
    let hit = false;

    if (!anchored && patSegs.length === 1) {
      const seg = patSegs[0]!;
      if (seg === "*" || seg === "**") {
        hit = true;
      } else if (matchSingleSegment(seg, pathSegs[pathSegs.length - 1]!)) {
        hit = !dirOnly || isDir;
      } else if (pathSegs.length > 1) {
        // Check if any ancestor directory matches this unanchored directory entry (e.g. "dist" matches "dist/index.js")
        for (let k = 0; k < pathSegs.length - 1; k++) {
          if (matchSingleSegment(seg, pathSegs[k]!)) {
            hit = true;
            break;
          }
        }
      }
    } else {
      if (matchSegmentSequence(patSegs, pathSegs)) {
        hit = !dirOnly || isDir;
      } else if (pathSegs.length > patSegs.length) {
        if (matchSegmentSequence(patSegs, pathSegs.slice(0, patSegs.length))) {
          hit = true;
        }
      } else if (isDir && pathSegs.length < patSegs.length) {
        if (matchSegmentSequence(patSegs.slice(0, pathSegs.length), pathSegs)) {
          hit = true;
        }
      }
    }

    if (hit) included = !neg;
  }
  return included;
}

/** Evaluate ordered gitignore-style rules with ancestor directory pruning (reused by npm nested & fallback scopes). */
function evalRulesWithAncestorPruning(
  rules: readonly ParsedRule[],
  normPath: string,
  isDir: boolean,
): { ignored: boolean; winningRule?: ParsedRule; prunedDir?: string } {
  const segs = normPath.split("/");
  for (let depth = 1; depth < segs.length; depth++) {
    const ancDir = segs.slice(0, depth).join("/");
    const ancRes = evalGitDirect(rules, ancDir, true);
    if (ancRes.ignored && ancRes.winningRule) {
      return { ignored: true, winningRule: ancRes.winningRule, prunedDir: ancDir };
    }
  }
  return evalGitDirect(rules, normPath, isDir);
}

/**
 * 3. Exact npm Pack Evaluator (`npm pack --dry-run --json --ignore-scripts` / `npm-packlist`).
 */
export function evalNpmPack(
  compiled: CompiledPolicySet,
  rawPath: string,
  isDir = false,
): SurfaceDecision | null {
  if (!compiled.hasNpmSurface) return null;
  const normPath = normalizeRelativePath(rawPath);
  if (normPath === "") {
    return { surface: "npm", ignored: false, verdict: "SHIPPED", reason: "Package root" };
  }

  const alwaysIgn = isNpmAlwaysIgnored(normPath);
  if (alwaysIgn) {
    return { surface: "npm", ignored: true, verdict: "IGNORED", reason: alwaysIgn };
  }

  const alwaysInc = isNpmAlwaysIncluded(normPath, compiled.packageJson);
  if (alwaysInc) {
    return { surface: "npm", ignored: false, verdict: "SHIPPED", reason: alwaysInc };
  }

  const orderedScopes = [...compiled.npmRuleScopes.entries()].sort((a, b) => {
    const da = dirDepth(a[0]);
    const db = dirDepth(b[0]);
    return da !== db ? da - db : a[0].localeCompare(b[0]);
  });

  // 3. Check `package.json "files"` allowlist if present
  const pkgFiles = compiled.packageJson?.files;
  if (Array.isArray(pkgFiles)) {
    const allowedByFiles = matchesPackageFilesAllowlist(normPath, isDir, pkgFiles);
    if (!allowedByFiles) {
      return {
        surface: "npm",
        ignored: true,
        verdict: "IGNORED",
        reason: `Excluded by package.json "files" allowlist (${JSON.stringify(pkgFiles)})`,
      };
    }
    // RT-11: Inside `package.json "files"` subdirectories, npm-packlist honors BOTH nested `.npmignore`
    // AND nested `.gitignore` (when nested `.npmignore` is absent) WITH ancestor directory pruning!
    const nestedRules: ParsedRule[] = [];
    for (const [dir, scope] of orderedScopes) {
      if (dir !== "") {
        nestedRules.push(...scope.rules);
      }
    }
    if (nestedRules.length > 0) {
      const nestedRes = evalRulesWithAncestorPruning(nestedRules, normPath, isDir);
      if (nestedRes.ignored && nestedRes.winningRule) {
        return {
          surface: "npm",
          ignored: true,
          verdict: "IGNORED",
          winningRule: {
            sourceFile: nestedRes.winningRule.sourceFile,
            lineNumber: nestedRes.winningRule.lineNumber,
            rawLine: nestedRes.winningRule.rawLine,
          },
          reason: `Excluded by nested ${nestedRes.winningRule.sourceFile}:${nestedRes.winningRule.lineNumber} inside package.json "files"`,
        };
      }
    }
    return {
      surface: "npm",
      ignored: false,
      verdict: "SHIPPED",
      reason: `Included by package.json "files" allowlist (SHIPPED in npm tarball)`,
    };
  }

  // 4. No `package.json "files"` -> walk ancestor dirs using `.npmignore` (or `.gitignore` fallback if absent)
  const activeRules: ParsedRule[] = [];
  for (const [, scope] of orderedScopes) {
    activeRules.push(...scope.rules);
  }

  const res = evalRulesWithAncestorPruning(activeRules, normPath, isDir);
  if (res.winningRule) {
    return {
      surface: "npm",
      ignored: res.ignored,
      verdict: res.ignored ? "IGNORED" : "SHIPPED",
      winningRule: {
        sourceFile: res.winningRule.sourceFile,
        lineNumber: res.winningRule.lineNumber,
        rawLine: res.winningRule.rawLine,
      },
      reason: res.prunedDir
        ? `Parent '${res.prunedDir}/' excluded by ${res.winningRule.sourceFile}:${res.winningRule.lineNumber}`
        : res.ignored
          ? `Excluded by ${res.winningRule.sourceFile}:${res.winningRule.lineNumber} ('${res.winningRule.rawLine}')`
          : `Re-included by ${res.winningRule.sourceFile}:${res.winningRule.lineNumber} ('${res.winningRule.rawLine}')`,
    };
  }

  return {
    surface: "npm",
    ignored: false,
    verdict: "SHIPPED",
    reason: compiled.rootNpmIgnoreShadowedGitIgnore
      ? "SHIPPED in npm pack — root .npmignore COMPLETELY DISABLED .gitignore fallback!"
      : "No matching npm ignore rule (SHIPPED in npm tarball)",
  };
}
