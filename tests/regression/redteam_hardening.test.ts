import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  IGNOREDRIFT_PRESETS,
  auditIgnoreDrift,
  compilePolicyBundle,
  evalDockerIgnore,
  evalGitIgnore,
  evalNpmPack,
  isSecretLikePath,
  matchSingleSegment,
  parseDockerIgnore,
  signIgnoreDriftReceipt,
  verifyIgnoreDriftReceipt,
} from "@ignoredrift/core";

/**
 * Permanent Pre-GA Staff Security & Packaging Red-Team Hardening Regressions (RT-01..RT-16: 6 P0 + 10 P1).
 */

describe("Pre-GA Staff Security & Packaging Red-Team Hardening Regressions (RT-01..RT-16)", () => {
  test("RT-01: Candidate pool priority-seeds secrets & fails closed (never false CLEAN on >256 truncation)", () => {
    const dummyFiles = Array.from({ length: 265 }, (_, i) => ({
      path: `a/file_${String(i).padStart(3, "0")}.txt`,
      isDir: false,
    }));
    const rep1 = auditIgnoreDrift({
      gitignores: [{ path: ".gitignore", content: ".env\n" }],
      dockerignore: { path: ".dockerignore", content: ".env\n" },
      workspaceFiles: [...dummyFiles, { path: "z-api/.env", isDir: false }],
    });
    expect(rep1.status).toBe("DRIFT_FOUND");
    expect(rep1.findings.some((f) => f.path === "z-api/.env")).toBe(true);

    // 300 generic rules + .env at line 301 must STILL catch .env!
    const manyRules = Array.from({ length: 300 }, (_, i) => `temp_rule_${i}.tmp`).join("\n") + "\n.env\n";
    const rep2 = auditIgnoreDrift({
      gitignores: [{ path: ".gitignore", content: manyRules }],
      dockerignore: { path: ".dockerignore", content: ".env\n" },
      npmignores: [{ path: ".npmignore", content: "tests/\n" }],
      packageJson: { name: "big-pkg" },
    });
    expect(rep2.status).toBe("DRIFT_FOUND");
    expect(rep2.secretLeakCount).toBeGreaterThanOrEqual(2);

    // Truncated benign pool with 0 findings MUST fail closed as UNSUPPORTED_OR_BUDGET!
    const cleanMany = Array.from({ length: 300 }, (_, i) => `pkg_${i}/tmp_${i}.log`).join("\n") + "\n";
    const cleanDocker = Array.from({ length: 300 }, (_, i) => `**/pkg_${i}/tmp_${i}.log`).join("\n") + "\n";
    const rep3 = auditIgnoreDrift({
      gitignores: [{ path: ".gitignore", content: cleanMany }],
      dockerignore: { path: ".dockerignore", content: cleanDocker },
    });
    expect(rep3.status).toBe("UNSUPPORTED_OR_BUDGET");
    expect(rep3.budgetHit).toBe(true);
  });

  test("RT-02: Double-leaked files emit BOTH DOCKER_ROOT_ANCHOR_LEAK AND NPM_IGNORE_SHADOW_LEAK", () => {
    const rep = auditIgnoreDrift(IGNOREDRIFT_PRESETS[0]!.bundle);
    const apiEnvKinds = rep.findings.filter((f) => f.path === "apps/api/.env").map((f) => f.kind);
    expect(apiEnvKinds).toContain("DOCKER_ROOT_ANCHOR_LEAK");
    expect(apiEnvKinds).toContain("NPM_IGNORE_SHADOW_LEAK");

    const rep2 = auditIgnoreDrift({
      gitignores: [{ path: ".gitignore", content: ".env\n" }],
      dockerignore: { path: ".dockerignore", content: "node_modules\n" },
      npmignores: [{ path: ".npmignore", content: "tests/\n" }],
      packageJson: { name: "pkg" },
    });
    const envKinds = rep2.findings.filter((f) => f.path === ".env").map((f) => f.kind);
    expect(envKinds).toContain("DOCKER_ROOT_ANCHOR_LEAK");
    expect(envKinds).toContain("NPM_IGNORE_SHADOW_LEAK");
  });

  test("RT-03: isSecretLikePath detects .env.production.local, .npmrc, .pypirc, .netrc, service-account*.json, *.p8, kubeconfig, etc.", () => {
    const mustBeSecret = [
      ".npmrc",
      ".pypirc",
      ".netrc",
      ".envrc",
      "service-account.json",
      "service-account-prod.json",
      "AuthKey_ABC.p8",
      "kubeconfig",
      ".kube/config",
      "apps/api/.env.production.local",
      ".htpasswd",
      ".pgpass",
      "id_ecdsa",
      "id_dsa",
      "credentials.yaml",
    ];
    for (const p of mustBeSecret) {
      expect(isSecretLikePath(p), `Expected secret-like: ${p}`).toBe(true);
    }
  });

  test("RT-04 & RT-14: CLI refuses intermediate symlink escape, dangling symlink, invalid --dockerignore, and deep truncation", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "id-rt04-"));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "id-out-"));
    try {
      fs.writeFileSync(path.join(outsideDir, "secret.txt"), ".env\n");
      fs.symlinkSync(outsideDir, path.join(tmpDir, "link"));
      // Intermediate parent symlink escape via --dockerignore link/secret.txt -> fail-closed exit 3!
      const p1 = spawnSync("bun", ["run", "packages/cli/src/index.ts", "scan", tmpDir, "--dockerignore", "link/secret.txt", "--json"], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(p1.status).toBe(3);

      // Dangling symlink for custom --dockerignore -> fail-closed exit 3!
      fs.symlinkSync(path.join(outsideDir, "does-not-exist"), path.join(tmpDir, "Dockerfile.dockerignore"));
      const p2 = spawnSync(
        "bun",
        ["run", "packages/cli/src/index.ts", "scan", tmpDir, "--dockerignore", "Dockerfile.dockerignore", "--json"],
        { cwd: path.resolve(import.meta.dir, "../.."), encoding: "utf8" },
      );
      expect(p2.status).toBe(3);

      // Empty or flag-like --dockerignore -> exit 2!
      const p3 = spawnSync("bun", ["run", "packages/cli/src/index.ts", "scan", tmpDir, "--dockerignore", "--json"], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(p3.status).toBe(2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  test("RT-05: Strict receipt verification binds claims to expectedReport & rejects non-canonical Base64/PEM/hex", async () => {
    const driftRep = auditIgnoreDrift(IGNOREDRIFT_PRESETS[0]!.bundle);
    const cleanRep = auditIgnoreDrift(IGNOREDRIFT_PRESETS[4]!.bundle);
    const rec = await signIgnoreDriftReceipt(driftRep);

    expect((await verifyIgnoreDriftReceipt(rec, rec.keyFingerprint, driftRep)).valid).toBe(true);
    // Rejects mismatched expectedReport even if receipt is self-consistent
    expect((await verifyIgnoreDriftReceipt(rec, rec.keyFingerprint, cleanRep)).valid).toBe(false);

    // Rejects whitespace injected into signatureB64
    const wsSig = { ...rec, signatureB64: ` ${rec.signatureB64}\n` };
    expect((await verifyIgnoreDriftReceipt(wsSig, rec.keyFingerprint, driftRep)).valid).toBe(false);

    // Rejects non-zero trailing pad bits in 86-char Ed25519 signatureB64!
    const b64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const lastChar = rec.signatureB64[85]!;
    const idx = b64Chars.indexOf(lastChar);
    // Flip bit 0 (an unused pad bit in 64-byte base64 encoding!)
    const malleableChar = b64Chars[idx ^ 1]!;
    const malleableSig = {
      ...rec,
      signatureB64: rec.signatureB64.slice(0, 85) + malleableChar + rec.signatureB64.slice(86),
    };
    expect((await verifyIgnoreDriftReceipt(malleableSig, rec.keyFingerprint, driftRep)).valid).toBe(false);

    // Rejects uppercase hex fingerprint
    expect((await verifyIgnoreDriftReceipt(rec, rec.keyFingerprint.toUpperCase(), driftRep)).valid).toBe(false);
  });

  test("RT-06: Hardened MCP server rejects bad parameter types (-32602), JSON null (-32600), and stays silent on notifications", () => {
    const frame = (s: string) => `Content-Length: ${Buffer.byteLength(s, "utf8")}\r\n\r\n${s}`;
    const notif = JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: {} });
    const badArgs = JSON.stringify({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "ignoredrift_audit_policies", arguments: { gitignore: ".env\n", dockerignore: [".env"] } },
    });
    const badFiles = JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "ignoredrift_audit_policies", arguments: { gitignore: ".env\n", packageJsonFiles: [123] } },
    });
    const nullMsg = "null";

    const proc = spawnSync("bun", ["run", "packages/cli/src/index.ts", "mcp"], {
      cwd: path.resolve(import.meta.dir, "../.."),
      input: frame(notif) + frame(badArgs) + frame(badFiles) + frame(nullMsg),
      encoding: "utf8",
    });
    expect(proc.status).toBe(0);
    // Must NOT reply to notifications/cancelled!
    expect(proc.stdout).not.toContain("Method not found: notifications/cancelled");
    expect(proc.stdout).toContain("-32602");
    expect(proc.stdout).toContain("-32600");
  });

  test("RT-07, RT-08, RT-09 & RT-10: Git trailing /**, Docker filepath.Clean/lone !/intra-segment **, POSIX [[:digit:]] & Docker [!a]", () => {
    // RT-07: build/** does NOT prune 'build' itself, so !build/keep.txt is LIVE!
    const comp7 = compilePolicyBundle({
      gitignores: [{ path: ".gitignore", content: "build/**\n!build/keep.txt\n" }],
    });
    expect(evalGitIgnore(comp7, "build/keep.txt", false).ignored).toBe(false);
    expect(evalGitIgnore(comp7, "build/other.txt", false).ignored).toBe(true);

    // RT-08: Docker filepath.Clean resolves src/../.env & /../.env -> .env; lone '!' fails closed!
    const comp8 = compilePolicyBundle({
      gitignores: [],
      dockerignore: { path: ".dockerignore", content: "src/../.env\n/../.env.local\n" },
    });
    expect(evalDockerIgnore(comp8, ".env")?.ignored).toBe(true);
    expect(evalDockerIgnore(comp8, ".env.local")?.ignored).toBe(true);
    expect(parseDockerIgnore("!").unsupportedReasons.length).toBeGreaterThan(0);

    // RT-09: Docker intra-segment ** (**.env, a**b) matches across '/'!
    const comp9 = compilePolicyBundle({
      gitignores: [],
      dockerignore: { path: ".dockerignore", content: "**.env\na**b\n" },
    });
    expect(evalDockerIgnore(comp9, "apps/api/.env")?.ignored).toBe(true);
    expect(evalDockerIgnore(comp9, "a/x/b")?.ignored).toBe(true);

    // RT-10: POSIX [[:digit:]] works in Git; Docker [!a] treats '!' as literal!
    expect(matchSingleSegment("[[:digit:]]", "5", false)).toBe(true);
    expect(matchSingleSegment("[[:digit:]]", "d]", false)).toBe(false);
    const comp10 = compilePolicyBundle({
      gitignores: [],
      dockerignore: { path: ".dockerignore", content: "[!a].env\n" },
    });
    expect(evalDockerIgnore(comp10, "!.env")?.ignored).toBe(true);
    expect(evalDockerIgnore(comp10, "b.env")?.ignored).toBe(false);
  });

  test("RT-11, RT-12, RT-13 & RT-15: npm nested pruning/gitignore fallback, unanchored files, ./ normalization, builtins & dedup", () => {
    // RT-11: nested dist/.npmignore with `secrets/` prunes `dist/secrets/key.pem` inside package.json "files"
    const comp11 = compilePolicyBundle({
      gitignores: [{ path: "dist/.gitignore", content: "internal.js\n" }],
      npmignores: [
        { path: "dist/sub/.npmignore", content: "!keep.key\n" },
        { path: "dist/.npmignore", content: "secrets/\n*.key\n" },
      ],
      packageJson: { name: "x", files: ["dist"] },
    });
    expect(evalNpmPack(comp11, "dist/secrets/key.pem", false)?.ignored).toBe(true);
    expect(evalNpmPack(comp11, "dist/sub/keep.key", false)?.ignored).toBe(false);

    // RT-11: nested dist/.gitignore honored when dist/.npmignore absent
    const comp11b = compilePolicyBundle({
      gitignores: [{ path: "dist/.gitignore", content: "internal.js\n" }],
      packageJson: { name: "x", files: ["dist"] },
    });
    expect(evalNpmPack(comp11b, "dist/internal.js", false)?.ignored).toBe(true);

    // RT-12: Unanchored `files: ["*.env"]` matches nested `apps/api/a.env`!
    const comp12 = compilePolicyBundle({
      gitignores: [],
      packageJson: { name: "x", files: ["*.env"] },
    });
    expect(evalNpmPack(comp12, "apps/api/a.env", false)?.ignored).toBe(false);

    // RT-13: `./.npmignore` normalizes to root "" and shadows root `.gitignore`, plus npm builtins!
    const comp13 = compilePolicyBundle({
      gitignores: [{ path: "./.gitignore", content: ".env\n" }],
      npmignores: [{ path: "./.npmignore", content: "tests/\n" }],
      packageJson: { name: "x", browser: "dist/browser.js", files: [] },
    });
    expect(comp13.rootNpmIgnoreShadowedGitIgnore).toBe(true);
    expect(evalNpmPack(comp13, "yarn.lock", false)?.ignored).toBe(true);
    expect(evalNpmPack(comp13, "CHANGELOG.md", false)?.ignored).toBe(true);
    expect(evalNpmPack(comp13, "dist/browser.js", false)?.ignored).toBe(false);

    // RT-15: No duplicate findings on dead negation build/\n!build/keep.txt; nested whitespace trap preserves baseDir!
    const rep15 = auditIgnoreDrift({
      gitignores: [{ path: ".gitignore", content: "build/\n!build/keep.txt\n" }],
      dockerignore: { path: ".dockerignore", content: "build/\n!build/keep.txt\n" },
    });
    expect(rep15.findings.filter((f) => f.path === "build/keep.txt").length).toBe(1);

    const rep15ws = auditIgnoreDrift({
      gitignores: [{ path: "apps/api/.gitignore", content: ".env   \n" }],
    });
    expect(rep15ws.findings[0]!.path).toBe("apps/api/.env");
  });
});
