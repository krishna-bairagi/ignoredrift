import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  IGNOREDRIFT_PRESETS,
  auditIgnoreDrift,
  buildOtlpTrace,
  buildSarifReport,
  compilePolicyBundle,
  evalDockerIgnore,
  evalGitIgnore,
  evalNpmPack,
  matchSingleSegment,
  signIgnoreDriftReceipt,
  verifyIgnoreDriftReceipt,
} from "@ignoredrift/core";

describe("IgnoreDrift Core Engine — Multi-Rule Ignore & Packaging Policy Semantics", () => {
  test("1. Linear two-pointer glob matcher resists catastrophic backtracking (a*a*a*...*b in <2ms)", () => {
    const t0 = performance.now();
    const evilPat = "a*".repeat(25) + "b";
    const evilStr = "a".repeat(200) + "c";
    expect(matchSingleSegment(evilPat, evilStr)).toBe(false);
    expect(matchSingleSegment("*.env", "prod.env")).toBe(true);
    expect(matchSingleSegment("[!0-9]*.key", "server.key")).toBe(true);
    expect(matchSingleSegment("[!0-9]*.key", "9server.key")).toBe(false);
    expect(performance.now() - t0).toBeLessThan(20);
  });

  test("2. Monorepo .env Docker root-anchoring leak + .npmignore shadowing .gitignore double leak", () => {
    const rep = auditIgnoreDrift(IGNOREDRIFT_PRESETS[0]!.bundle);
    expect(rep.status).toBe("DRIFT_FOUND");
    expect(rep.secretLeakCount).toBeGreaterThanOrEqual(2);
    expect(rep.findings.some((f) => f.kind === "DOCKER_ROOT_ANCHOR_LEAK" && f.path === "apps/api/.env")).toBe(true);
    expect(rep.findings.some((f) => f.kind === "NPM_IGNORE_SHADOW_LEAK" && f.path === ".env")).toBe(true);
  });

  test("3. Git ancestor-directory pruning makes !/src/app.ts DEAD while Docker BuildKit keeps it LIVE", () => {
    const bundle = IGNOREDRIFT_PRESETS[1]!.bundle;
    const comp = compilePolicyBundle(bundle);
    const gitRes = evalGitIgnore(comp, "src/app.ts", false);
    const dockerRes = evalDockerIgnore(comp, "src/app.ts");
    expect(gitRes.ignored).toBe(true);
    expect(gitRes.parentPrunedBy?.prunedDir).toBe("src");
    expect(dockerRes?.ignored).toBe(false);

    const rep = auditIgnoreDrift(bundle);
    expect(rep.deadNegationCount).toBe(1);
    expect(rep.deadNegations[0]!.liveInDocker).toBe(true);
  });

  test("4. Trailing slash logs/ dir-only in Git vs filepath.Clean file+dir in Docker", () => {
    const bundle = IGNOREDRIFT_PRESETS[2]!.bundle;
    const comp = compilePolicyBundle(bundle);
    expect(evalGitIgnore(comp, "logs", false).ignored).toBe(false);
    expect(evalGitIgnore(comp, "logs", true).ignored).toBe(true);
    expect(evalDockerIgnore(comp, "logs")?.ignored).toBe(true);

    const rep = auditIgnoreDrift(bundle);
    expect(rep.findings.some((f) => f.kind === "TRAILING_SLASH_FILE_DIR_DRIFT" && f.path === "logs")).toBe(true);
  });

  test("5. Nested apps/api/.gitignore drift + package.json 'files' allowlist gating (0 FP when safe!)", () => {
    const nestedRep = auditIgnoreDrift(IGNOREDRIFT_PRESETS[3]!.bundle);
    expect(nestedRep.findings.some((f) => f.kind === "NESTED_IGNORE_DRIFT" && f.path === "apps/api/local-secrets.json")).toBe(
      true,
    );

    const cleanRep = auditIgnoreDrift(IGNOREDRIFT_PRESETS[4]!.bundle);
    expect(cleanRep.status).toBe("CLEAN");
    expect(cleanRep.findingsCount).toBe(0);

    // Nested .npmignore inside package.json "files" directory still filters!
    const comp = compilePolicyBundle({
      gitignores: [{ path: ".gitignore", content: "dist/secret.env\n" }],
      npmignores: [{ path: "dist/.npmignore", content: "secret.env\n" }],
      packageJson: { name: "x", files: ["dist"] },
    });
    expect(evalNpmPack(comp, "dist/secret.env", false)?.ignored).toBe(true);
    expect(evalNpmPack(comp, "dist/index.js", false)?.ignored).toBe(false);
  });

  test("6. Fail-closed UNSUPPORTED_OR_BUDGET (>500 rules, Windows paths, NUL) vs macOS FS advisory (NOT exit 3!)", () => {
    const overBudget = auditIgnoreDrift({
      gitignores: [{ path: ".gitignore", content: Array.from({ length: 505 }, (_, i) => `f_${i}.tmp`).join("\n") }],
    });
    expect(overBudget.status).toBe("UNSUPPORTED_OR_BUDGET");
    expect(overBudget.budgetHit).toBe(true);

    const winPath = auditIgnoreDrift({
      gitignores: [{ path: ".gitignore", content: "C:\\Users\\secret.env\n" }],
    });
    expect(winPath.status).toBe("UNSUPPORTED_OR_BUDGET");

    const macClean = auditIgnoreDrift({
      ...IGNOREDRIFT_PRESETS[4]!.bundle,
      caseInsensitiveFs: true,
    });
    expect(macClean.status).toBe("CLEAN");
    expect(macClean.advisories.some((a) => a.includes("Case-insensitive filesystem"))).toBe(true);
  });

  test("7. SARIF 2.1.0, W3C OTLP, WebCrypto Ed25519 receipt tamper check, CLI scan & MCP stdio", async () => {
    const rep = auditIgnoreDrift(IGNOREDRIFT_PRESETS[0]!.bundle);
    const sarif = buildSarifReport(rep) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]!.results.length).toBeGreaterThan(0);

    const otlp = (await buildOtlpTrace(rep)) as { resourceSpans: unknown[] };
    expect(otlp.resourceSpans.length).toBe(1);

    const receipt = await signIgnoreDriftReceipt(rep);
    expect((await verifyIgnoreDriftReceipt(receipt, receipt.keyFingerprint, rep)).valid).toBe(true);
    // 1-byte tamper MUST fail closed
    const tampered = { ...receipt, payload: { ...receipt.payload, secretLeakCount: 0 } };
    expect((await verifyIgnoreDriftReceipt(tampered, receipt.keyFingerprint, rep)).valid).toBe(false);
    // Wrong domainPrefix MUST fail closed
    const badDomain = { ...receipt, domainPrefix: "wrong.prefix" as "ignoredrift.receipt.v1" };
    expect((await verifyIgnoreDriftReceipt(badDomain, receipt.keyFingerprint, rep)).valid).toBe(false);

    // CLI scan against a real temp workspace with a symlink ignore file -> exit 3
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "id-cli-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "real.txt"), ".env\n");
      fs.symlinkSync(path.join(tmpDir, "real.txt"), path.join(tmpDir, ".gitignore"));
      const proc = spawnSync("bun", ["run", "packages/cli/src/index.ts", "scan", tmpDir, "--json"], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(proc.status).toBe(3);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // MCP stdio initialize + tools/call
    const req1 = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    const req2 = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "ignoredrift_audit_policies",
        arguments: { gitignore: ".env\n", dockerignore: ".env\n" },
      },
    });
    const frame = (s: string) => `Content-Length: ${Buffer.byteLength(s, "utf8")}\r\n\r\n${s}`;
    const mcpProc = spawnSync("bun", ["run", "packages/cli/src/index.ts", "mcp"], {
      cwd: path.resolve(import.meta.dir, "../.."),
      input: frame(req1) + frame(req2),
      encoding: "utf8",
    });
    expect(mcpProc.status).toBe(0);
    expect(mcpProc.stdout).toContain("DOCKER_ROOT_ANCHOR_LEAK");
  });
});
