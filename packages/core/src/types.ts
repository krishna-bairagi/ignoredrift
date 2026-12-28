/**
 * IgnoreDrift v1.0.0 — Zero-dependency Repository Ignore-Policy & Packaging Leak Types.
 * Pure TypeScript, zero Node Buffer imports, safe for browsers (CSP connect-src 'none') and CLI.
 */

export const IGNOREDRIFT_VERSION = "1.0.0";

export const MAX_RULES_PER_FILE = 500;
export const MAX_TOTAL_RULES = 1500;
export const MAX_CANDIDATES = 256;
export const MAX_PATTERN_LENGTH = 512;

export type SurfaceId = "git" | "docker" | "npm";

export type AuditStatus = "CLEAN" | "DRIFT_FOUND" | "UNSUPPORTED_OR_BUDGET";

export type DriftKind =
  | "DOCKER_ROOT_ANCHOR_LEAK"
  | "NPM_IGNORE_SHADOW_LEAK"
  | "GIT_DEAD_NEGATION"
  | "TRAILING_SLASH_FILE_DIR_DRIFT"
  | "NESTED_IGNORE_DRIFT"
  | "WHITESPACE_OR_ESCAPE_TRAP"
  | "CROSS_SURFACE_DRIFT";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface IgnoreFileInput {
  /** POSIX path relative to repo root, e.g. ".gitignore", "apps/api/.gitignore", ".dockerignore", ".npmignore" */
  path: string;
  /** Raw UTF-8 text contents */
  content: string;
}

export interface PackageJsonManifest {
  name?: string;
  version?: string;
  files?: string[];
  main?: string;
  bin?: string | Record<string, string>;
  browser?: string | Record<string, string>;
  /** Relative directory of this package.json ("" for repo root, "packages/sdk" for workspace pkg) */
  dir?: string;
}

export interface WorkspaceEntry {
  path: string;
  isDir: boolean;
}

export interface IgnorePolicyBundle {
  /** Root and nested .gitignore files (e.g. ".gitignore", "apps/api/.gitignore") */
  gitignores: readonly IgnoreFileInput[];
  /** Optional .git/info/exclude content */
  gitInfoExclude?: string;
  /** Optional .dockerignore (or <Dockerfile>.dockerignore) */
  dockerignore?: IgnoreFileInput | null;
  /** Root and nested .npmignore files (e.g. ".npmignore", "packages/sdk/.npmignore") */
  npmignores?: readonly IgnoreFileInput[];
  /** Optional root package.json manifest (for npm pack "files" allowlist & entrypoints) */
  packageJson?: PackageJsonManifest | null;
  /** Optional real workspace files discovered on disk */
  workspaceFiles?: readonly WorkspaceEntry[];
  /** Optional flag indicating host OS is case-insensitive (macOS APFS / Windows NTFS) -> advisory only */
  caseInsensitiveFs?: boolean;
  /** Optional list of unsupported constructs detected during filesystem scan (e.g. symlink escape) */
  scanUnsupportedReasons?: readonly string[];
}

export interface ParsedRule {
  sourceFile: string;
  /** Owning directory relative to repo root ("" for root, "apps/api" for "apps/api/.gitignore") */
  baseDir: string;
  /** 1-indexed line number in sourceFile */
  lineNumber: number;
  rawLine: string;
  /** Cleaned pattern string after comment/negation/trailing-space/slash parsing */
  pattern: string;
  negated: boolean;
  dirOnly: boolean;
  /** True if pattern contains a slash before the last char (git anchoring) */
  anchored: boolean;
  /** Segments split on '/' (empty segments removed) */
  segments: readonly string[];
  /** True if line had trailing unescaped spaces (stripped in git, preserved in docker!) */
  hadTrailingUnescapedSpace: boolean;
  /** Raw unstripped pattern (for docker/moby exact parity) */
  rawUnstrippedPattern: string;
  /** True if pattern starts with escaped \# or \! */
  hadLeadingEscape: boolean;
}

export interface RuleParseResult {
  rules: ParsedRule[];
  unsupportedReasons: string[];
  budgetHit: boolean;
  warnings: string[];
}

export interface SurfaceDecision {
  surface: SurfaceId;
  /** True = excluded/ignored; False = included/shipped */
  ignored: boolean;
  /** Human-readable status: IGNORED | SHIPPED | TRACKED | DEAD_NEGATION */
  verdict: "IGNORED" | "SHIPPED";
  /** Winning rule that decided this path (if any) */
  winningRule?: {
    sourceFile: string;
    lineNumber: number;
    rawLine: string;
  };
  /** Set in Git when an ancestor directory was excluded, preventing child !negation */
  parentPrunedBy?: {
    prunedDir: string;
    sourceFile: string;
    lineNumber: number;
    rawLine: string;
  };
  /** Human-readable reason (e.g. "package.json files allowlist", "npm always-included", ".npmignore shadowed .gitignore") */
  reason: string;
}

export interface CandidateEvaluation {
  path: string;
  isDir: boolean;
  isLiveWorkspaceFile: boolean;
  isSecretLike: boolean;
  git: SurfaceDecision;
  docker: SurfaceDecision | null;
  npm: SurfaceDecision | null;
}

export interface DriftFinding {
  id: string;
  kind: DriftKind;
  severity: Severity;
  path: string;
  isDir: boolean;
  isLiveWorkspaceFile: boolean;
  isSecretLike: boolean;
  title: string;
  explanation: string;
  remediation: string;
  decisions: {
    git: SurfaceDecision;
    docker: SurfaceDecision | null;
    npm: SurfaceDecision | null;
  };
  sourceRule?: {
    sourceFile: string;
    lineNumber: number;
    rawLine: string;
  };
  localReproCmd: string;
}

export interface DeadNegationFinding {
  sourceFile: string;
  lineNumber: number;
  rawLine: string;
  witnessPath: string;
  prunedDir: string;
  prunedByFile: string;
  prunedByLine: number;
  prunedByRule: string;
  liveInDocker: boolean;
}

export interface DriftAuditReport {
  schemaVersion: "ignoredrift.report.v1";
  toolVersion: string;
  completenessMode: "BOUNDED_POLICY_SYNTHESIS";
  status: AuditStatus;
  analyzedSurfaces: SurfaceId[];
  totalRulesParsed: number;
  candidatesEvaluated: number;
  findingsCount: number;
  secretLeakCount: number;
  deadNegationCount: number;
  findings: DriftFinding[];
  deadNegations: DeadNegationFinding[];
  advisories: string[];
  unsupportedReasons: string[];
  budgetHit: boolean;
  elapsedMs: number;
}

export interface IgnoreDriftPreset {
  id: string;
  name: string;
  shortTag: string;
  description: string;
  bundle: IgnorePolicyBundle;
}
