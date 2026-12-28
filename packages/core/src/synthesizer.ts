/**
 * IgnoreDrift Bounded Polynomial Policy Drift & Secret-Leak Synthesizer (`BOUNDED_POLICY_SYNTHESIS`).
 *
 * Hardened via Pre-GA Red-Team Audit (RT-01, RT-02, RT-03, RT-15):
 *  - RT-01: Priority-seeds secret-like workspaceFiles -> TARGETED_SECRET_TEMPLATES -> !negation/secret rules ->
 *    remaining files/rules; fails closed (`UNSUPPORTED_OR_BUDGET`) if truncation drops unchecked candidates
 *    with 0 findings so IgnoreDrift NEVER silently returns false `CLEAN`!
 *  - RT-02: Emits ALL independent surface leaks per path (BOTH Docker AND npm when both leak!); removes dead branch #4.
 *  - RT-03: Expanded `SECRET_LIKE_RE` & `TARGETED_SECRET_TEMPLATES` (.env.production.local, .npmrc, .pypirc,
 *    .netrc, .envrc, service-account*.json, *.p8, kubeconfig, .kube/config, .htpasswd, .pgpass, id_ecdsa, id_dsa, etc.).
 *  - RT-15: Deduplicates dead-negation findings with candidate findings, preserves `r.dirOnly`, and
 *    materializes trailing-space witnesses with `materializeRuleWitness(r)` (including `r.baseDir`).
 */

import {
  compilePolicyBundle,
  evalDockerIgnore,
  evalGitIgnore,
  evalNpmPack,
  type CompiledPolicySet,
} from "./evaluators.ts";
import { materializeSegment, normalizeRelativePath } from "./matcher.ts";
import {
  IGNOREDRIFT_VERSION,
  MAX_CANDIDATES,
  type CandidateEvaluation,
  type DeadNegationFinding,
  type DriftAuditReport,
  type DriftFinding,
  type DriftKind,
  type IgnoreDriftPreset,
  type IgnorePolicyBundle,
  type ParsedRule,
  type Severity,
  type SurfaceId,
} from "./types.ts";

// RT-03: Comprehensive production secret filename matcher (incl. multi-dot .env.production.local, .npmrc, service-account*.json, *.p8, kubeconfig)
const SECRET_LIKE_RE =
  /(^|\/)(\.env(\.[a-z0-9_.-]+)?|\.envrc|\.npmrc|\.pypirc|\.netrc|\.htpasswd|\.pgpass|secrets?\.(json|ya?ml|toml|txt)|credentials\.(json|ya?ml|toml)|service[-_]account[^/]*\.json|kubeconfig(\.[^/]+)?|\.kube\/config|id_rsa(\.pub)?|id_ed25519|id_ecdsa|id_dsa|.*\.(pem|key|p8|p12|pfx|jks|tfstate(\.backup)?|tfvars|kdbx)|\.aws\/credentials|local-secrets\.json)$/i;

const TARGETED_SECRET_TEMPLATES: readonly string[] = [
  ".env",
  ".env.local",
  ".env.production.local",
  "apps/api/.env",
  "services/billing/.env",
  ".npmrc",
  "config/secrets.json",
  "config/service-account.json",
  "certs/server.key",
  "keys/id_rsa",
  "credentials.json",
  "kubeconfig",
  "infra/terraform.tfstate",
];

export function isSecretLikePath(path: string): boolean {
  return SECRET_LIKE_RE.test(normalizeRelativePath(path));
}

function shellSingleQuote(s: string): string {
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

function buildLocalReproCommand(path: string, isDir: boolean, hasDocker: boolean, hasNpm: boolean): string {
  const parts: string[] = [];
  const gitTarget = isDir ? `${path}/` : path;
  parts.push(
    `printf '%s\\0' ${shellSingleQuote(gitTarget)} | GIT_CONFIG_NOSYSTEM=1 git -c core.excludesFile=/dev/null -c core.ignoreCase=false check-ignore -v -z --stdin`,
  );
  if (hasNpm) {
    parts.push(`npm pack --dry-run --json --ignore-scripts`);
  }
  if (hasDocker && !hasNpm) {
    parts.push(`# Verify against BuildKit: docker build --progress=plain .`);
  }
  return parts.join(" ; ");
}

interface CandidateSpec {
  path: string;
  isDir: boolean;
  isLiveWorkspaceFile: boolean;
}

function materializeRuleWitness(rule: ParsedRule): string {
  const segs = rule.segments.map((s) => materializeSegment(s));
  const localPath = segs.join("/");
  if (rule.baseDir !== "") {
    return `${rule.baseDir}/${localPath}`;
  }
  return localPath;
}

/**
 * RT-01: Priority-seeded bounded candidate collection so secret-like workspace files,
 * secret templates, and secret/negation rules are NEVER starved by hundreds of generic rules!
 */
function collectBoundedCandidates(
  bundle: IgnorePolicyBundle,
  compiled: CompiledPolicySet,
): { candidates: CandidateSpec[]; budgetTruncated: boolean } {
  const seen = new Map<string, CandidateSpec>();
  let budgetTruncated = false;

  const add = (rawPath: string, isDir: boolean, isLive: boolean): void => {
    const norm = normalizeRelativePath(rawPath);
    if (!norm || norm === ".") return;
    const key = `${norm}\0${isDir ? "D" : "F"}`;
    const existing = seen.get(key);
    if (existing) {
      if (isLive) existing.isLiveWorkspaceFile = true;
      return;
    }
    if (seen.size >= MAX_CANDIDATES) {
      budgetTruncated = true;
      return;
    }
    seen.set(key, { path: norm, isDir, isLiveWorkspaceFile: isLive });
  };

  const wsFiles = bundle.workspaceFiles ?? [];

  // Tier 1: Live secret-like workspace files FIRST!
  for (const wf of wsFiles) {
    if (!wf.isDir && isSecretLikePath(wf.path)) {
      add(wf.path, false, true);
    }
  }

  // Tier 2: Targeted high-risk secret templates when cross-surface comparison is active!
  if (compiled.dockerRules !== null || compiled.hasNpmSurface) {
    for (const tmpl of TARGETED_SECRET_TEMPLATES) {
      add(tmpl, false, false);
    }
  }

  const allRules: ParsedRule[] = [...compiled.gitRules, ...(compiled.dockerRules ?? [])];
  for (const scope of compiled.npmRuleScopes.values()) {
    if (scope.source === "npmignore") allRules.push(...scope.rules);
  }

  const emitRuleCandidates = (r: ParsedRule): void => {
    const concrete = materializeRuleWitness(r);
    add(concrete, false, false);
    if (r.dirOnly || r.rawLine.trim().endsWith("/")) {
      add(concrete, true, false);
      add(`${concrete}/app.txt`, false, false);
    }
    if (r.segments.length === 1 && r.segments[0] !== "*" && r.segments[0] !== "**") {
      const segLit = materializeSegment(r.segments[0]!);
      if (r.baseDir === "") {
        add(segLit, false, false);
        add(`apps/api/${segLit}`, false, false);
      } else {
        add(`${r.baseDir}/${segLit}`, false, false);
        add(`${r.baseDir}/sub/${segLit}`, false, false);
      }
    }
    if (r.negated) {
      add(concrete, r.dirOnly, false);
      if (!concrete.includes(".")) {
        add(`${concrete}/index.ts`, false, false);
      }
    }
  };

  // Tier 3: Negation rules & secret-like rules BEFORE generic rules!
  const genericRules: ParsedRule[] = [];
  for (const r of allRules) {
    const concrete = materializeRuleWitness(r);
    if (r.negated || isSecretLikePath(concrete) || r.dirOnly || r.rawLine.trim().endsWith("/")) {
      emitRuleCandidates(r);
    } else {
      genericRules.push(r);
    }
  }

  // Also check secret-like entries explicitly listed in package.json "files"
  if (Array.isArray(compiled.packageJson?.files)) {
    for (const f of compiled.packageJson.files) {
      const cleanDir = normalizeRelativePath(f);
      if (cleanDir && !cleanDir.startsWith("!") && isSecretLikePath(cleanDir)) {
        add(cleanDir, false, false);
      }
    }
  }

  // Tier 4: Remaining live workspace files
  for (const wf of wsFiles) {
    add(wf.path, wf.isDir, true);
  }

  // Tier 5: Remaining generic rules
  for (const r of genericRules) {
    emitRuleCandidates(r);
  }

  return { candidates: [...seen.values()], budgetTruncated };
}

/** Detect all `!negation` rules in `.gitignore` that are DEAD due to ancestor directory pruning. */
function detectGitDeadNegations(compiled: CompiledPolicySet): Array<DeadNegationFinding & { isDir: boolean }> {
  const dead: Array<DeadNegationFinding & { isDir: boolean }> = [];
  const seenKey = new Set<string>();

  for (const r of compiled.gitRules) {
    if (!r.negated) continue;
    const witness = materializeRuleWitness(r);
    if (!witness.includes("/")) continue;

    // RT-15: Preserve r.dirOnly when evaluating dead negations!
    const gitDec = evalGitIgnore(compiled, witness, r.dirOnly);
    if (gitDec.ignored && gitDec.parentPrunedBy) {
      const key = `${r.sourceFile}:${r.lineNumber}`;
      if (seenKey.has(key)) continue;
      seenKey.add(key);

      const dockerDec = evalDockerIgnore(compiled, witness);
      dead.push({
        sourceFile: r.sourceFile,
        lineNumber: r.lineNumber,
        rawLine: r.rawLine,
        witnessPath: witness,
        isDir: r.dirOnly,
        prunedDir: gitDec.parentPrunedBy.prunedDir,
        prunedByFile: gitDec.parentPrunedBy.sourceFile,
        prunedByLine: gitDec.parentPrunedBy.lineNumber,
        prunedByRule: gitDec.parentPrunedBy.rawLine,
        liveInDocker: dockerDec !== null && !dockerDec.ignored,
      });
    }
  }

  return dead;
}

interface ClassifiedFinding {
  kind: DriftKind;
  severity: Severity;
  title: string;
  explanation: string;
  remediation: string;
}

/**
 * RT-02: Evaluate EVERY surface independently and return ALL applicable findings for `(path, isDir)`!
 * Fixes suppression of `NPM_IGNORE_SHADOW_LEAK` when Docker also leaks, and eliminates dead branch #4.
 */
function classifyFindings(
  ev: CandidateEvaluation,
  compiled: CompiledPolicySet,
  deadNegationPaths: ReadonlySet<string>,
): ClassifiedFinding[] {
  const out: ClassifiedFinding[] = [];
  const secret = ev.isSecretLike;

  // 1. Docker ships a file that Git hides!
  //    (RT-15: Skip generic DOCKER_ROOT_ANCHOR_LEAK if already covered as a dead-negation finding on the same path!)
  if (ev.git.ignored && ev.docker !== null && !ev.docker.ignored && !deadNegationPaths.has(ev.path)) {
    const isNestedGitignore =
      ev.git.winningRule !== undefined &&
      ev.git.winningRule.sourceFile.includes("/") &&
      ev.git.winningRule.sourceFile !== ".git/info/exclude";

    if (isNestedGitignore) {
      out.push({
        kind: "NESTED_IGNORE_DRIFT",
        severity: secret ? "CRITICAL" : "HIGH",
        title: `Nested ${ev.git.winningRule!.sourceFile} hides '${ev.path}', but .dockerignore SHIPS it into Docker context`,
        explanation: `${ev.git.reason}; Docker BuildKit only reads root .dockerignore (not nested .gitignore files), so '${ev.path}' is uploaded into the Docker build context.`,
        remediation: `Add '${ev.path}' (or '**/${ev.path.split("/").pop()}') to root .dockerignore.`,
      });
    } else if (ev.path.includes("/")) {
      out.push({
        kind: "DOCKER_ROOT_ANCHOR_LEAK",
        severity: secret ? "CRITICAL" : "HIGH",
        title: `Docker SHIPS '${ev.path}' (hidden by .gitignore — unanchored .dockerignore rule is root-only!)`,
        explanation: `${ev.git.reason}. In Docker BuildKit (moby/patternmatcher), an unanchored pattern like '${ev.git.winningRule?.rawLine ?? ".env"}' only matches at context root, NOT inside subdirectories like '${ev.path}'.`,
        remediation: `Prefix the .dockerignore rule with '**/' (e.g. '**/${ev.path.split("/").pop()}') so BuildKit excludes nested copies at any depth.`,
      });
    } else {
      out.push({
        kind: "DOCKER_ROOT_ANCHOR_LEAK",
        severity: secret ? "CRITICAL" : "MEDIUM",
        title: `Docker SHIPS '${ev.path}' while .gitignore hides it`,
        explanation: `${ev.git.reason}, whereas .dockerignore does not exclude '${ev.path}' (${ev.docker.reason}).`,
        remediation: `Add '${ev.path}' (or '**/${ev.path}') to .dockerignore.`,
      });
    }
  }

  // 2. npm pack ships a file that Git hides! (Evaluated INDEPENDENTLY of Docker — RT-02!)
  if (ev.git.ignored && ev.npm !== null && !ev.npm.ignored && !deadNegationPaths.has(ev.path)) {
    const allowedByExplicitFiles = ev.npm.reason.includes('package.json "files"');
    if (!allowedByExplicitFiles || secret) {
      const shadowed = compiled.rootNpmIgnoreShadowedGitIgnore;
      out.push({
        kind: "NPM_IGNORE_SHADOW_LEAK",
        severity: secret ? "CRITICAL" : "HIGH",
        title: shadowed
          ? `npm pack SHIPS '${ev.path}' — .npmignore silently disabled .gitignore!`
          : `npm pack SHIPS '${ev.path}' while .gitignore hides it`,
        explanation: shadowed
          ? `${ev.git.reason}. Because a root .npmignore exists, npm-packlist COMPLETELY IGNORES .gitignore — causing '${ev.path}' to be packed into published tarballs!`
          : `${ev.git.reason}, yet npm pack includes '${ev.path}' (${ev.npm.reason}).`,
        remediation: `Prefer an explicit allowlist in package.json "files" (e.g. ["dist"]) or explicitly exclude '${ev.path}' in .npmignore.`,
      });
    }
  }

  // 3. Trailing-slash file vs dir drift
  if (!ev.isDir && !ev.git.ignored && ev.docker !== null && ev.docker.ignored) {
    const dockerRaw = ev.docker.winningRule?.rawLine.trim() ?? "";
    if (dockerRaw.endsWith("/")) {
      out.push({
        kind: "TRAILING_SLASH_FILE_DIR_DRIFT",
        severity: "MEDIUM",
        title: `Trailing-slash drift on file '${ev.path}': Docker strips '/' from '${dockerRaw}' and ignores files too`,
        explanation: `In .gitignore, '${dockerRaw}' matches directories ONLY, so file '${ev.path}' is kept. In Docker (moby/patternmatcher), filepath.Clean strips the trailing '/', silently excluding regular file '${ev.path}'.`,
        remediation: `Do not rely on trailing '/' in .dockerignore to distinguish files from directories; rename or negate '!${ev.path}' explicitly.`,
      });
    }
  }

  // 4. General cross-surface divergence where Docker hides something Git keeps (live workspace only)
  if (
    out.length === 0 &&
    !ev.git.ignored &&
    ev.docker !== null &&
    ev.docker.ignored &&
    ev.isLiveWorkspaceFile
  ) {
    out.push({
      kind: "CROSS_SURFACE_DRIFT",
      severity: "LOW",
      title: `Workspace path '${ev.path}' is tracked in Git but excluded from Docker`,
      explanation: `Git includes '${ev.path}', while Docker excludes it via ${ev.docker.reason}.`,
      remediation: `Confirm '${ev.path}' is intentionally omitted from the Docker build context.`,
    });
  }

  return out;
}

/**
 * Main entrypoint: Audit an IgnorePolicyBundle across Git, Docker BuildKit, and npm pack.
 */
export function auditIgnoreDrift(bundle: IgnorePolicyBundle): DriftAuditReport {
  const t0 = performance.now();
  const compiled = compilePolicyBundle(bundle);

  const analyzedSurfaces: SurfaceId[] = ["git"];
  if (compiled.dockerRules !== null) analyzedSurfaces.push("docker");
  if (compiled.hasNpmSurface) analyzedSurfaces.push("npm");

  const advisories: string[] = [...compiled.warnings];
  if (bundle.caseInsensitiveFs) {
    advisories.push(
      "Case-insensitive filesystem detected (macOS APFS / Windows NTFS): Git core.ignoreCase may fold paths differently than Linux CI containers.",
    );
  }

  if (compiled.unsupportedReasons.length > 0 || compiled.budgetHit) {
    return {
      schemaVersion: "ignoredrift.report.v1",
      toolVersion: IGNOREDRIFT_VERSION,
      completenessMode: "BOUNDED_POLICY_SYNTHESIS",
      status: "UNSUPPORTED_OR_BUDGET",
      analyzedSurfaces,
      totalRulesParsed: compiled.totalRulesParsed,
      candidatesEvaluated: 0,
      findingsCount: 0,
      secretLeakCount: 0,
      deadNegationCount: 0,
      findings: [],
      deadNegations: [],
      advisories,
      unsupportedReasons: compiled.unsupportedReasons,
      budgetHit: compiled.budgetHit,
      elapsedMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  const { candidates, budgetTruncated } = collectBoundedCandidates(bundle, compiled);
  if (budgetTruncated) {
    advisories.push(`Candidate witness pool capped at ${MAX_CANDIDATES} unique paths (BOUNDED_POLICY_SYNTHESIS).`);
  }

  const deadNegationsFull = detectGitDeadNegations(compiled);
  const deadNegations: DeadNegationFinding[] = deadNegationsFull.map(({ isDir: _d, ...rest }) => rest);
  const deadNegationPaths = new Set<string>(deadNegationsFull.map((d) => d.witnessPath));

  const findings: DriftFinding[] = [];
  const seenFindingKey = new Set<string>();

  for (const dn of deadNegationsFull) {
    const gitDec = evalGitIgnore(compiled, dn.witnessPath, dn.isDir);
    const dockerDec = evalDockerIgnore(compiled, dn.witnessPath);
    const npmDec = evalNpmPack(compiled, dn.witnessPath, dn.isDir);
    const fKey = `DEAD_NEG:${dn.sourceFile}:${dn.lineNumber}`;
    seenFindingKey.add(fKey);
    findings.push({
      id: `ID-${String(findings.length + 1).padStart(3, "0")}`,
      kind: "GIT_DEAD_NEGATION",
      severity: dn.liveInDocker ? "HIGH" : "MEDIUM",
      path: dn.witnessPath,
      isDir: dn.isDir,
      isLiveWorkspaceFile: false,
      isSecretLike: isSecretLikePath(dn.witnessPath),
      title: dn.liveInDocker
        ? `DEAD !negation '${dn.rawLine}' (${dn.sourceFile}:${dn.lineNumber}) — ignored by Git, LIVE in Docker!`
        : `DEAD !negation '${dn.rawLine}' (${dn.sourceFile}:${dn.lineNumber}) — parent '${dn.prunedDir}/' is pruned!`,
      explanation: `Rule '${dn.rawLine}' at ${dn.sourceFile}:${dn.lineNumber} can NEVER match in Git because ancestor directory '${dn.prunedDir}/' was excluded by '${dn.prunedByRule}' (${dn.prunedByFile}:${dn.prunedByLine}).${dn.liveInDocker ? " Meanwhile, Docker BuildKit DOES include it!" : ""}`,
      remediation: `Un-ignore ancestor directory '!${dn.prunedDir}/' before '${dn.rawLine}' in ${dn.sourceFile}.`,
      decisions: { git: gitDec, docker: dockerDec, npm: npmDec },
      sourceRule: { sourceFile: dn.sourceFile, lineNumber: dn.lineNumber, rawLine: dn.rawLine },
      localReproCmd: buildLocalReproCommand(dn.witnessPath, dn.isDir, dockerDec !== null, npmDec !== null),
    });
  }

  for (const cand of candidates) {
    const git = evalGitIgnore(compiled, cand.path, cand.isDir);
    const docker = evalDockerIgnore(compiled, cand.path);
    const npm = evalNpmPack(compiled, cand.path, cand.isDir);

    const ev: CandidateEvaluation = {
      path: cand.path,
      isDir: cand.isDir,
      isLiveWorkspaceFile: cand.isLiveWorkspaceFile,
      isSecretLike: isSecretLikePath(cand.path),
      git,
      docker,
      npm,
    };

    const classifiedList = classifyFindings(ev, compiled, deadNegationPaths);
    for (const classified of classifiedList) {
      // RT-15: Deduplicate by `(kind, path)` so file+dir probes don't double-report the same leak path!
      const key = `${classified.kind}:${ev.path}`;
      if (seenFindingKey.has(key)) continue;
      seenFindingKey.add(key);

      findings.push({
        id: `ID-${String(findings.length + 1).padStart(3, "0")}`,
        kind: classified.kind,
        severity: classified.severity,
        path: ev.path,
        isDir: ev.isDir,
        isLiveWorkspaceFile: ev.isLiveWorkspaceFile,
        isSecretLike: ev.isSecretLike,
        title: classified.title,
        explanation: classified.explanation,
        remediation: classified.remediation,
        decisions: { git, docker, npm },
        sourceRule: git.winningRule ?? docker?.winningRule ?? npm?.winningRule,
        localReproCmd: buildLocalReproCommand(ev.path, ev.isDir, docker !== null, npm !== null),
      });
    }
  }

  // RT-15: Materialize whitespace-trap witness path WITH r.baseDir (never evaluate literal `*.pem` or drop baseDir!)
  for (const r of compiled.gitRules) {
    if (r.hadTrailingUnescapedSpace) {
      const fKey = `WS:${r.sourceFile}:${r.lineNumber}`;
      if (seenFindingKey.has(fKey)) continue;
      seenFindingKey.add(fKey);
      const witness = materializeRuleWitness(r);
      const gitDec = evalGitIgnore(compiled, witness, r.dirOnly);
      const dockerDec = evalDockerIgnore(compiled, witness);
      const npmDec = evalNpmPack(compiled, witness, r.dirOnly);
      findings.push({
        id: `ID-${String(findings.length + 1).padStart(3, "0")}`,
        kind: "WHITESPACE_OR_ESCAPE_TRAP",
        severity: "MEDIUM",
        path: witness,
        isDir: r.dirOnly,
        isLiveWorkspaceFile: false,
        isSecretLike: isSecretLikePath(witness),
        title: `Trailing unescaped whitespace on '${r.rawLine}' (${r.sourceFile}:${r.lineNumber})`,
        explanation: `Git strips trailing unescaped whitespace so '${r.rawLine}' matches '${witness}', which can diverge from editors or tools expecting literal whitespace.`,
        remediation: `Remove trailing spaces on ${r.sourceFile}:${r.lineNumber} (or escape intentional spaces with '\\ ').`,
        decisions: { git: gitDec, docker: dockerDec, npm: npmDec },
        sourceRule: { sourceFile: r.sourceFile, lineNumber: r.lineNumber, rawLine: r.rawLine },
        localReproCmd: buildLocalReproCommand(witness, r.dirOnly, dockerDec !== null, npmDec !== null),
      });
    }
  }

  const sevRank: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  findings.sort((a, b) => {
    const sr = sevRank[a.severity] - sevRank[b.severity];
    if (sr !== 0) return sr;
    if (a.isLiveWorkspaceFile !== b.isLiveWorkspaceFile) return a.isLiveWorkspaceFile ? -1 : 1;
    const pCmp = a.path.localeCompare(b.path);
    return pCmp !== 0 ? pCmp : a.kind.localeCompare(b.kind);
  });

  findings.forEach((f, idx) => {
    f.id = `ID-${String(idx + 1).padStart(3, "0")}`;
  });

  const secretLeakCount = findings.filter(
    (f) =>
      f.isSecretLike &&
      (f.kind === "DOCKER_ROOT_ANCHOR_LEAK" || f.kind === "NPM_IGNORE_SHADOW_LEAK" || f.kind === "NESTED_IGNORE_DRIFT"),
  ).length;

  // RT-01: Fail-closed if candidate pool truncated AND 0 findings were detected (NEVER silently return false CLEAN!)
  if (budgetTruncated && findings.length === 0) {
    return {
      schemaVersion: "ignoredrift.report.v1",
      toolVersion: IGNOREDRIFT_VERSION,
      completenessMode: "BOUNDED_POLICY_SYNTHESIS",
      status: "UNSUPPORTED_OR_BUDGET",
      analyzedSurfaces,
      totalRulesParsed: compiled.totalRulesParsed,
      candidatesEvaluated: candidates.length,
      findingsCount: 0,
      secretLeakCount: 0,
      deadNegationCount: 0,
      findings: [],
      deadNegations: [],
      advisories,
      unsupportedReasons: [
        `Candidate pool truncated at ${MAX_CANDIDATES} paths with 0 findings; refusing false CLEAN verdict (fail-closed).`,
      ],
      budgetHit: true,
      elapsedMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  return {
    schemaVersion: "ignoredrift.report.v1",
    toolVersion: IGNOREDRIFT_VERSION,
    completenessMode: "BOUNDED_POLICY_SYNTHESIS",
    status: findings.length > 0 ? "DRIFT_FOUND" : "CLEAN",
    analyzedSurfaces,
    totalRulesParsed: compiled.totalRulesParsed,
    candidatesEvaluated: candidates.length,
    findingsCount: findings.length,
    secretLeakCount,
    deadNegationCount: deadNegations.length,
    findings,
    deadNegations,
    advisories,
    unsupportedReasons: [],
    budgetHit: budgetTruncated,
    elapsedMs: Number((performance.now() - t0).toFixed(3)),
  };
}

/** 6 Real-World Curated Monorepo Ignore-Policy Presets (leading with 0-click .env Docker + npm Double Leak!). */
export const IGNOREDRIFT_PRESETS: readonly IgnoreDriftPreset[] = [
  {
    id: "monorepo_env_double_leak",
    name: "Monorepo .env Docker + npm Double Leak",
    shortTag: "CRITICAL · .env Leak",
    description:
      ".gitignore hides .env & *.key everywhere — yet .dockerignore's root-only '.env' SHIPS apps/api/.env into Docker, and a 1-line .npmignore disables .gitignore so npm pack SHIPS .env & certs/server.key!",
    bundle: {
      gitignores: [
        {
          path: ".gitignore",
          content: "# Local secrets & keys\n.env\n.env.local\n*.key\nnode_modules/\ndist/\n",
        },
      ],
      dockerignore: {
        path: ".dockerignore",
        content: "# Copied from .gitignore — BUG: root-anchored in BuildKit!\n.env\n*.key\nnode_modules\n.git\n",
      },
      npmignores: [
        {
          path: ".npmignore",
          content: "# Added to exclude tests — BUG: disables .gitignore completely!\ntests/\n",
        },
      ],
      packageJson: {
        name: "@acme/payments-sdk",
        version: "1.4.0",
        main: "dist/index.js",
      },
      workspaceFiles: [
        { path: ".env", isDir: false },
        { path: ".env.local", isDir: false },
        { path: "apps/api/.env", isDir: false },
        { path: "certs/server.key", isDir: false },
        { path: "src/index.ts", isDir: false },
        { path: "package.json", isDir: false },
      ],
    },
  },
  {
    id: "dead_negation_parent_prune",
    name: "Dead !Negation (* + !/src/app.ts)",
    shortTag: "HIGH · Parent Pruned",
    description:
      "In .gitignore, '*' prunes directory 'src/' so '!/src/app.ts' is DEAD forever. In Docker BuildKit (moby/patternmatcher), '!/src/app.ts' is LIVE and shipped!",
    bundle: {
      gitignores: [{ path: ".gitignore", content: "*\n!/src/app.ts\n" }],
      dockerignore: { path: ".dockerignore", content: "*\n!/src/app.ts\n" },
    },
  },
  {
    id: "trailing_slash_logs",
    name: "Trailing Slash (logs/ Dir-Only vs File)",
    shortTag: "MEDIUM · filepath.Clean",
    description:
      ".gitignore treats 'logs/' as directory-only (keeps file 'logs'). Docker's moby/patternmatcher runs filepath.Clean which strips '/', silently excluding file 'logs' too!",
    bundle: {
      gitignores: [{ path: ".gitignore", content: "logs/\n" }],
      dockerignore: { path: ".dockerignore", content: "logs/\n" },
      workspaceFiles: [
        { path: "logs", isDir: false },
        { path: "logs/server.log", isDir: false },
      ],
    },
  },
  {
    id: "nested_gitignore_monorepo",
    name: "Nested apps/api/.gitignore vs Root .dockerignore",
    shortTag: "CRITICAL · Monorepo Drift",
    description:
      "Team adds 'local-secrets.json' inside apps/api/.gitignore. Git hides it, but Docker BuildKit ignores nested .gitignore files and ships apps/api/local-secrets.json!",
    bundle: {
      gitignores: [
        { path: ".gitignore", content: "node_modules/\n" },
        { path: "apps/api/.gitignore", content: "local-secrets.json\n.env.local\n" },
      ],
      dockerignore: { path: ".dockerignore", content: "**/node_modules\n.git\n" },
      workspaceFiles: [
        { path: "apps/api/local-secrets.json", isDir: false },
        { path: "apps/api/.env.local", isDir: false },
        { path: "apps/api/server.ts", isDir: false },
      ],
    },
  },
  {
    id: "npm_files_allowlist_safe",
    name: 'Hardened package.json "files" + **/.env (0 Leaks)',
    shortTag: "CLEAN · 0 Drift",
    description:
      'Demonstrates the hardened fix: \'**/.env\' & \'**/*.key\' in .dockerignore + explicit package.json "files": ["dist"] allowlist -> 0 leaks, 0 false positives!',
    bundle: {
      gitignores: [{ path: ".gitignore", content: ".env\n.env.local\n*.key\nnode_modules/\n" }],
      dockerignore: { path: ".dockerignore", content: "**/.env\n**/.env.local\n**/*.key\n**/node_modules\n.git\n" },
      npmignores: [{ path: ".npmignore", content: "tests/\n" }],
      packageJson: {
        name: "@acme/clean-sdk",
        version: "2.0.0",
        main: "dist/index.js",
        files: ["dist"],
      },
      workspaceFiles: [
        { path: ".env", isDir: false },
        { path: "apps/api/.env", isDir: false },
        { path: "dist/index.js", isDir: false },
        { path: "package.json", isDir: false },
      ],
    },
  },
  {
    id: "trailing_space_trap",
    name: "Trailing Unescaped Space Trap (.env )",
    shortTag: "MEDIUM · Whitespace",
    description:
      "Trailing unescaped space on '.env ' is silently stripped by Git but creates subtle rule drift across editors and ignore processors.",
    bundle: {
      gitignores: [{ path: ".gitignore", content: ".env   \n*.pem\n" }],
      dockerignore: { path: ".dockerignore", content: "**/.env\n**/*.pem\n" },
    },
  },
];
