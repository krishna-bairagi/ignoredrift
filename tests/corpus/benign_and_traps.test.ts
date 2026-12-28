import { describe, expect, test } from "bun:test";
import { auditIgnoreDrift, type IgnorePolicyBundle } from "@ignoredrift/core";

/**
 * 105 Benign Clean Monorepo Policies (0.0% FPR) + 12 Adversarial Packaging/Ignore Traps (100% Recall)
 * + 500-Iteration Deterministic Mulberry32 Property Fuzzer.
 */

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("IgnoreDrift Precision Corpus (105 Benign 0.0% FPR + 12 Traps 100% Recall + 500-iter Fuzzer)", () => {
  test("105/105 Hardened Benign Monorepo Policies produce 0.0% FPR (CLEAN)", () => {
    const benignBundles: IgnorePolicyBundle[] = [];

    // 35 aligned Git + Docker (**/-prefixed) policies
    const cleanPatterns = [
      ".env",
      ".env.local",
      ".env.production",
      "*.key",
      "*.pem",
      "*.log",
      "*.tmp",
      "*.bak",
      "*.swp",
      "*.sqlite",
      "*.db",
      "secrets.json",
      "credentials.json",
      "id_rsa",
      "terraform.tfstate",
      "coverage",
      "node_modules",
      "dist",
      "build",
      ".cache",
      ".turbo",
      ".next",
      "out",
      "tmp",
      "artifacts",
      "reports",
      "*.pid",
      "*.seed",
      "*.tgz",
      "*.zip",
      "*.map",
      "*.tsbuildinfo",
      "local-secrets.json",
      ".env.test",
      "private.p12",
    ];
    for (let i = 0; i < 35; i++) {
      const p = cleanPatterns[i]!;
      benignBundles.push({
        gitignores: [{ path: ".gitignore", content: `${p}\n` }],
        dockerignore: { path: ".dockerignore", content: `**/${p}\n` },
      });
    }

    // 35 aligned Git + Docker + npm (package.json "files": ["dist"] allowlist!) policies
    for (let i = 0; i < 35; i++) {
      const p = cleanPatterns[i]!;
      benignBundles.push({
        gitignores: [{ path: ".gitignore", content: `${p}\n.env\n*.key\n` }],
        dockerignore: { path: ".dockerignore", content: `**/${p}\n**/.env\n**/*.key\n` },
        npmignores: [{ path: ".npmignore", content: `tests/\n` }],
        packageJson: { name: `@acme/pkg-${i}`, version: "1.0.0", main: "dist/index.js", files: ["dist"] },
      });
    }

    // 35 aligned Git + npm (NO .npmignore, clean fallback to .gitignore) + root-anchored Git/Docker parity
    for (let i = 0; i < 35; i++) {
      const dir = `svc_${i}`;
      benignBundles.push({
        gitignores: [{ path: ".gitignore", content: `/${dir}/secret.env\n!/${dir}/public.txt\n` }],
        dockerignore: { path: ".dockerignore", content: `${dir}/secret.env\n!${dir}/public.txt\n` },
        packageJson: { name: `@acme/svc-${i}`, version: "1.0.0" },
      });
    }

    expect(benignBundles.length).toBe(105);

    let falsePositives = 0;
    const fpDetails: string[] = [];
    for (let i = 0; i < benignBundles.length; i++) {
      const rep = auditIgnoreDrift(benignBundles[i]!);
      if (rep.status !== "CLEAN" || rep.findingsCount !== 0) {
        falsePositives++;
        fpDetails.push(`#${i}: status=${rep.status} findings=${rep.findings.map((f) => `${f.kind}:${f.path}`).join(",")}`);
      }
    }
    expect(fpDetails).toEqual([]);
    expect(falsePositives).toBe(0);
  });

  test("12/12 Adversarial Cross-Surface Ignore & Packaging Traps achieve 100% Recall", () => {
    const traps: Array<{ name: string; bundle: IgnorePolicyBundle; expectedKind: string }> = [
      {
        name: "T01: Unanchored .env in .dockerignore leaks apps/api/.env",
        bundle: {
          gitignores: [{ path: ".gitignore", content: ".env\n" }],
          dockerignore: { path: ".dockerignore", content: ".env\n" },
        },
        expectedKind: "DOCKER_ROOT_ANCHOR_LEAK",
      },
      {
        name: "T02: Unanchored *.key in .dockerignore leaks certs/server.key",
        bundle: {
          gitignores: [{ path: ".gitignore", content: "*.key\n" }],
          dockerignore: { path: ".dockerignore", content: "*.key\n" },
        },
        expectedKind: "DOCKER_ROOT_ANCHOR_LEAK",
      },
      {
        name: "T03: 1-line .npmignore shadows .gitignore and leaks .env into npm pack",
        bundle: {
          gitignores: [{ path: ".gitignore", content: ".env\n*.pem\n" }],
          npmignores: [{ path: ".npmignore", content: "tests/\n" }],
          packageJson: { name: "leaky-pkg" },
        },
        expectedKind: "NPM_IGNORE_SHADOW_LEAK",
      },
      {
        name: "T04: Dead !/src/app.ts under * in .gitignore vs live in .dockerignore",
        bundle: {
          gitignores: [{ path: ".gitignore", content: "*\n!/src/app.ts\n" }],
          dockerignore: { path: ".dockerignore", content: "*\n!/src/app.ts\n" },
        },
        expectedKind: "GIT_DEAD_NEGATION",
      },
      {
        name: "T05: Dead !build/public/app.js under build/ in .gitignore",
        bundle: {
          gitignores: [{ path: ".gitignore", content: "build/\n!build/public/app.js\n" }],
        },
        expectedKind: "GIT_DEAD_NEGATION",
      },
      {
        name: "T06: Trailing slash logs/ dir-only in Git vs file+dir in Docker",
        bundle: {
          gitignores: [{ path: ".gitignore", content: "logs/\n" }],
          dockerignore: { path: ".dockerignore", content: "logs/\n" },
        },
        expectedKind: "TRAILING_SLASH_FILE_DIR_DRIFT",
      },
      {
        name: "T07: Nested apps/api/.gitignore hides local-secrets.json shipped by root .dockerignore",
        bundle: {
          gitignores: [
            { path: ".gitignore", content: "node_modules/\n" },
            { path: "apps/api/.gitignore", content: "local-secrets.json\n" },
          ],
          dockerignore: { path: ".dockerignore", content: "**/node_modules\n" },
        },
        expectedKind: "NESTED_IGNORE_DRIFT",
      },
      {
        name: "T08: .git/info/exclude hides credentials.json shipped by .dockerignore",
        bundle: {
          gitignores: [{ path: ".gitignore", content: "node_modules/\n" }],
          gitInfoExclude: "credentials.json\n",
          dockerignore: { path: ".dockerignore", content: "**/node_modules\n" },
        },
        expectedKind: "DOCKER_ROOT_ANCHOR_LEAK",
      },
      {
        name: "T09: package.json 'files': ['dist', 'config'] leaks config/.env hidden by .gitignore",
        bundle: {
          gitignores: [{ path: ".gitignore", content: ".env\n" }],
          packageJson: { name: "cfg-pkg", files: ["dist", "config"] },
          workspaceFiles: [{ path: "config/.env", isDir: false }],
        },
        expectedKind: "NPM_IGNORE_SHADOW_LEAK",
      },
      {
        name: "T10: Trailing unescaped whitespace on '.env   ' in .gitignore",
        bundle: {
          gitignores: [{ path: ".gitignore", content: ".env   \n" }],
          dockerignore: { path: ".dockerignore", content: "**/.env\n" },
        },
        expectedKind: "WHITESPACE_OR_ESCAPE_TRAP",
      },
      {
        name: "T11: .dockerignore omits terraform.tfstate hidden by .gitignore",
        bundle: {
          gitignores: [{ path: ".gitignore", content: "*.tfstate\n" }],
          dockerignore: { path: ".dockerignore", content: "**/node_modules\n" },
        },
        expectedKind: "DOCKER_ROOT_ANCHOR_LEAK",
      },
      {
        name: "T12: Nested packages/sdk/.npmignore shadows .gitignore inside workspace pkg",
        bundle: {
          gitignores: [{ path: ".gitignore", content: "secrets.json\n" }],
          npmignores: [{ path: ".npmignore", content: "*.spec.ts\n" }],
          packageJson: { name: "sdk" },
          workspaceFiles: [{ path: "config/secrets.json", isDir: false }],
        },
        expectedKind: "NPM_IGNORE_SHADOW_LEAK",
      },
    ];

    expect(traps.length).toBe(12);
    for (const t of traps) {
      const rep = auditIgnoreDrift(t.bundle);
      expect(rep.status, t.name).toBe("DRIFT_FOUND");
      expect(
        rep.findings.some((f) => f.kind === t.expectedKind),
        `${t.name} expected ${t.expectedKind}, got ${rep.findings.map((f) => f.kind).join(",")}`,
      ).toBe(true);
    }
  });

  test("500-iteration deterministic Mulberry32 property fuzzer never crashes and stays bounded", () => {
    const rng = mulberry32(0x1337c0de);
    const tokens = [".env", "*.key", "src/", "!src/app.ts", "dist", "**/logs", "a*b", "build/", "*", "# comment", "foo/bar.txt"];

    for (let i = 0; i < 500; i++) {
      const genFile = (n: number) =>
        Array.from({ length: n }, () => tokens[Math.floor(rng() * tokens.length)]!).join("\n");
      const rep = auditIgnoreDrift({
        gitignores: [{ path: ".gitignore", content: genFile(1 + Math.floor(rng() * 8)) }],
        dockerignore: rng() > 0.2 ? { path: ".dockerignore", content: genFile(1 + Math.floor(rng() * 8)) } : null,
        npmignores: rng() > 0.5 ? [{ path: ".npmignore", content: genFile(1 + Math.floor(rng() * 4)) }] : [],
        packageJson: rng() > 0.5 ? { name: "fuzz-pkg", files: rng() > 0.5 ? ["dist"] : undefined } : null,
      });
      expect(["CLEAN", "DRIFT_FOUND", "UNSUPPORTED_OR_BUDGET"]).toContain(rep.status);
      expect(rep.elapsedMs).toBeLessThan(200);
    }
  });
});
