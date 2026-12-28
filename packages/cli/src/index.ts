#!/usr/bin/env bun
/**
 * IgnoreDrift CLI & Read-Only JSON-RPC 2.0 MCP Stdio Server (Hardened via RT-04, RT-06, RT-13, RT-14).
 */

import * as fs from "node:fs";
import * as path from "node:path";
import {
  IGNOREDRIFT_PRESETS,
  IGNOREDRIFT_VERSION,
  auditIgnoreDrift,
  buildOtlpTrace,
  buildSarifReport,
  signIgnoreDriftReceipt,
  type DriftAuditReport,
  type IgnoreFileInput,
  type IgnorePolicyBundle,
  type PackageJsonManifest,
  type WorkspaceEntry,
} from "@ignoredrift/core";

const MAX_IGNORE_FILE_BYTES = 256 * 1024;
const MAX_WALK_DEPTH = 6;
const MAX_WORKSPACE_FILES = 1500;
const MAX_MCP_HEADER_BYTES = 16 * 1024;
const MAX_MCP_BODY_BYTES = 4 * 1024 * 1024;
const SKIP_DIRS = new Set([".git", "node_modules", ".hg", ".svn", ".next", ".turbo", ".cache"]);

/**
 * RT-04: Walk every path segment under `absRoot` with `lstatSync` (rejecting intermediate symlinks,
 * dangling symlinks, escapes outside `realRoot`, and surfacing EACCES/EIO fail-closed instead of swallowing!).
 */
function safeReadWorkspaceFile(
  absRoot: string,
  realRoot: string,
  relPath: string,
  unsupportedOut: string[],
): string | null {
  const cleanRel = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  const targetAbs = path.resolve(absRoot, cleanRel);
  if (targetAbs !== absRoot && !targetAbs.startsWith(absRoot + path.sep)) {
    unsupportedOut.push(`Path escapes workspace root (fail-closed): ${relPath}`);
    return null;
  }

  // Walk every intermediate segment from absRoot to targetAbs using lstatSync!
  const relSegs = path.relative(absRoot, targetAbs).split(path.sep).filter(Boolean);
  let cur = absRoot;
  for (let i = 0; i < relSegs.length; i++) {
    cur = path.join(cur, relSegs[i]!);
    let lst: fs.Stats;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return null;
      unsupportedOut.push(`Unreadable path '${relPath}' (${code ?? "IO_ERROR"}) — fail-closed.`);
      return null;
    }
    if (lst.isSymbolicLink()) {
      unsupportedOut.push(`Symlink segment refused (fail-closed): ${path.relative(absRoot, cur)}`);
      return null;
    }
    if (i === relSegs.length - 1) {
      if (!lst.isFile()) return null;
      if (lst.size > MAX_IGNORE_FILE_BYTES) {
        unsupportedOut.push(`File exceeds ${MAX_IGNORE_FILE_BYTES} byte limit: ${relPath}`);
        return null;
      }
    }
  }

  try {
    const realTarget = fs.realpathSync(targetAbs);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      unsupportedOut.push(`Resolved realpath escapes workspace root: ${relPath}`);
      return null;
    }
    return fs.readFileSync(realTarget, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    unsupportedOut.push(`Failed reading '${relPath}' (${code ?? "IO_ERROR"}) — fail-closed.`);
    return null;
  }
}

export function loadWorkspaceBundle(rootDir: string, customDockerignore?: string): IgnorePolicyBundle {
  const absRoot = path.resolve(rootDir);
  const realRoot = fs.realpathSync(absRoot);
  const gitignores: IgnoreFileInput[] = [];
  const npmignores: IgnoreFileInput[] = [];
  const workspaceFiles: WorkspaceEntry[] = [];
  const scanUnsupportedReasons: string[] = [];
  let dockerignore: IgnoreFileInput | null = null;
  let gitInfoExclude: string | undefined;
  let packageJson: PackageJsonManifest | null = null;

  // RT-04: Use lstat-verified reader (never fs.existsSync, which hides dangling symlinks!)
  const infoExclude = safeReadWorkspaceFile(absRoot, realRoot, ".git/info/exclude", scanUnsupportedReasons);
  if (infoExclude !== null) gitInfoExclude = infoExclude;

  const dockerRel = customDockerignore ?? ".dockerignore";
  const dockerTxt = safeReadWorkspaceFile(absRoot, realRoot, dockerRel, scanUnsupportedReasons);
  if (dockerTxt !== null) {
    dockerignore = { path: dockerRel.replace(/\\/g, "/"), content: dockerTxt };
  }

  const pkgRaw = safeReadWorkspaceFile(absRoot, realRoot, "package.json", scanUnsupportedReasons);
  if (pkgRaw !== null) {
    try {
      const parsed = JSON.parse(pkgRaw) as Record<string, unknown>;
      packageJson = {
        name: typeof parsed.name === "string" ? parsed.name : undefined,
        version: typeof parsed.version === "string" ? parsed.version : undefined,
        files: Array.isArray(parsed.files) ? parsed.files.filter((x): x is string => typeof x === "string") : undefined,
        main: typeof parsed.main === "string" ? parsed.main : undefined,
        browser:
          typeof parsed.browser === "string" ||
          (parsed.browser && typeof parsed.browser === "object" && !Array.isArray(parsed.browser))
            ? (parsed.browser as string | Record<string, string>)
            : undefined,
        bin:
          typeof parsed.bin === "string" || (parsed.bin && typeof parsed.bin === "object" && !Array.isArray(parsed.bin))
            ? (parsed.bin as string | Record<string, string>)
            : undefined,
      };
    } catch (err) {
      scanUnsupportedReasons.push(`Invalid root package.json: ${(err as Error).message}`);
    }
  }

  let depthTruncated = false;
  let filesTruncated = false;

  const walk = (dirAbs: string, relPrefix: string, depth: number): void => {
    if (depth > MAX_WALK_DEPTH) {
      depthTruncated = true;
      return;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dirAbs, { withFileTypes: true });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      scanUnsupportedReasons.push(`Unreadable directory '${relPrefix || "."}' (${code ?? "IO_ERROR"})`);
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const ent of entries) {
      const childAbs = path.join(dirAbs, ent.name);
      const childRel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;

      if (ent.isSymbolicLink()) {
        if (
          ent.name === ".gitignore" ||
          ent.name === ".npmignore" ||
          ent.name === ".dockerignore" ||
          ent.name.endsWith(".dockerignore")
        ) {
          scanUnsupportedReasons.push(`Symlink ignore file refused: ${childRel}`);
        }
        continue;
      }

      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        if (workspaceFiles.length < MAX_WORKSPACE_FILES) {
          workspaceFiles.push({ path: childRel, isDir: true });
        } else {
          filesTruncated = true;
        }
        walk(childAbs, childRel, depth + 1);
      } else if (ent.isFile()) {
        if (ent.name === ".gitignore") {
          const txt = safeReadWorkspaceFile(absRoot, realRoot, childRel, scanUnsupportedReasons);
          if (txt !== null) gitignores.push({ path: childRel, content: txt });
        } else if (ent.name === ".npmignore") {
          const txt = safeReadWorkspaceFile(absRoot, realRoot, childRel, scanUnsupportedReasons);
          if (txt !== null) npmignores.push({ path: childRel, content: txt });
        }
        if (workspaceFiles.length < MAX_WORKSPACE_FILES) {
          workspaceFiles.push({ path: childRel, isDir: false });
        } else {
          filesTruncated = true;
        }
      }
    }
  };

  walk(absRoot, "", 0);

  // RT-14: Never silently truncate walk depth or workspace file count!
  if (depthTruncated) {
    scanUnsupportedReasons.push(`Workspace exceeds max scan depth (${MAX_WALK_DEPTH}); deeper ignore files may be unexamined.`);
  }
  if (filesTruncated) {
    scanUnsupportedReasons.push(`Workspace exceeds max scan file cap (${MAX_WORKSPACE_FILES} entries).`);
  }

  return {
    gitignores,
    gitInfoExclude,
    dockerignore,
    npmignores,
    packageJson,
    workspaceFiles,
    caseInsensitiveFs: process.platform === "darwin" || process.platform === "win32",
    scanUnsupportedReasons,
  };
}

function formatTextReport(report: DriftAuditReport): string {
  const lines: string[] = [];
  lines.push(
    `IgnoreDrift v${report.toolVersion} — ${report.status} (${report.analyzedSurfaces.join(" / ")}) in ${report.elapsedMs} ms`,
  );
  lines.push(
    `Rules parsed: ${report.totalRulesParsed} | Candidates checked: ${report.candidatesEvaluated} | Findings: ${report.findingsCount} (Secret leaks: ${report.secretLeakCount}, Dead negations: ${report.deadNegationCount})`,
  );
  if (report.unsupportedReasons.length > 0) {
    lines.push("");
    lines.push("Fail-closed UNSUPPORTED_OR_BUDGET reasons:");
    for (const r of report.unsupportedReasons) lines.push(`  - ${r}`);
    return lines.join("\n");
  }
  if (report.findings.length === 0) {
    lines.push("No cross-surface ignore drift or secret leaks detected.");
  } else {
    lines.push("");
    for (const f of report.findings) {
      const tag = f.isLiveWorkspaceFile ? "[LIVE FILE]" : "[COUNTERFACTUAL]";
      lines.push(`[${f.severity}] ${f.id} ${f.kind} ${tag} -> ${f.path}`);
      lines.push(`  ${f.title}`);
      lines.push(
        `  GIT=${f.decisions.git.verdict} | DOCKER=${f.decisions.docker?.verdict ?? "N/A"} | NPM=${f.decisions.npm?.verdict ?? "N/A"}`,
      );
      lines.push(`  Fix: ${f.remediation}`);
    }
  }
  if (report.advisories.length > 0) {
    lines.push("");
    lines.push("Advisories:");
    for (const a of report.advisories) lines.push(`  * ${a}`);
  }
  return lines.join("\n");
}

function exitCodeForReport(report: DriftAuditReport): number {
  if (report.status === "UNSUPPORTED_OR_BUDGET") return 3;
  if (report.status === "DRIFT_FOUND") return 1;
  return 0;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === "object" && !Array.isArray(v));
}

/**
 * RT-06: Hardened Read-Only JSON-RPC 2.0 MCP Stdio Server:
 *  - Strict plain-object validation (`-32600` on JSON null/array)
 *  - Silent drop for unknown notifications (missing `id`)
 *  - Strict parameter type validation (`-32602` on non-string dockerignore/npmignore or non-string-array packageJsonFiles)
 *  - Bounded header buffer (`16 KiB`), duplicate Content-Length rejection, and fail-closed exit on >4 MiB framing DoS!
 */
async function runMcpServer(): Promise<void> {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const chunks: Uint8Array[] = [];
  let totalBuffered = 0;

  const send = (obj: Record<string, unknown>): void => {
    const body = enc.encode(JSON.stringify(obj));
    const header = enc.encode(`Content-Length: ${body.byteLength}\r\n\r\n`);
    const out = new Uint8Array(header.byteLength + body.byteLength);
    out.set(header, 0);
    out.set(body, header.byteLength);
    process.stdout.write(out);
  };

  const flattenBuffer = (): Uint8Array => {
    if (chunks.length === 0) return new Uint8Array(0);
    if (chunks.length === 1) return chunks[0]!;
    const flat = new Uint8Array(totalBuffered);
    let off = 0;
    for (const c of chunks) {
      flat.set(c, off);
      off += c.byteLength;
    }
    chunks.length = 0;
    chunks.push(flat);
    return flat;
  };

  const consumePrefix = (n: number): void => {
    const flat = flattenBuffer();
    const rest = flat.subarray(n);
    chunks.length = 0;
    if (rest.byteLength > 0) chunks.push(rest);
    totalBuffered = rest.byteLength;
  };

  const findHeaderEnd = (bytes: Uint8Array): number => {
    const limit = Math.min(bytes.length, MAX_MCP_HEADER_BYTES);
    for (let i = 0; i <= limit - 4; i++) {
      if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) {
        return i;
      }
    }
    return -1;
  };

  const handleMessage = async (raw: unknown): Promise<void> => {
    if (!isPlainObject(raw)) {
      send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: expected JSON object" } });
      return;
    }
    const hasId = Object.prototype.hasOwnProperty.call(raw, "id");
    const id = hasId ? (raw.id ?? null) : undefined;
    const method = raw.method;
    if (typeof method !== "string") {
      if (hasId) send({ jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid Request: missing string method" } });
      return;
    }

    if (method === "initialize") {
      if (hasId) {
        send({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "ignoredrift", version: IGNOREDRIFT_VERSION },
          },
        });
      }
      return;
    }
    if (!hasId) {
      // JSON-RPC 2.0: NEVER reply to notifications!
      return;
    }

    if (method === "tools/list") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          tools: [
            {
              name: "ignoredrift_audit_policies",
              description:
                "Audit .gitignore, .dockerignore, .npmignore, and package.json for cross-surface secret leaks and dead negations.",
              inputSchema: {
                type: "object",
                properties: {
                  gitignore: { type: "string" },
                  dockerignore: { type: "string" },
                  npmignore: { type: "string" },
                  packageJsonFiles: { type: "array", items: { type: "string" } },
                },
                required: ["gitignore"],
              },
            },
          ],
        },
      });
      return;
    }

    if (method === "tools/call") {
      if (!isPlainObject(raw.params)) {
        send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params: expected object" } });
        return;
      }
      const params = raw.params;
      if (params.name !== "ignoredrift_audit_policies") {
        send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool '${String(params.name)}'` } });
        return;
      }
      if (!isPlainObject(params.arguments)) {
        send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid arguments: expected object" } });
        return;
      }
      const args = params.arguments;
      if (typeof args.gitignore !== "string") {
        send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Missing required string parameter 'gitignore'" } });
        return;
      }
      if (args.dockerignore !== undefined && typeof args.dockerignore !== "string") {
        send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Parameter 'dockerignore' must be a string" } });
        return;
      }
      if (args.npmignore !== undefined && typeof args.npmignore !== "string") {
        send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Parameter 'npmignore' must be a string" } });
        return;
      }
      if (args.packageJsonFiles !== undefined) {
        if (!Array.isArray(args.packageJsonFiles) || !args.packageJsonFiles.every((x) => typeof x === "string")) {
          send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Parameter 'packageJsonFiles' must be an array of strings" } });
          return;
        }
      }

      const bundle: IgnorePolicyBundle = {
        gitignores: [{ path: ".gitignore", content: args.gitignore }],
        dockerignore: args.dockerignore !== undefined ? { path: ".dockerignore", content: args.dockerignore } : null,
        npmignores: args.npmignore !== undefined ? [{ path: ".npmignore", content: args.npmignore }] : [],
        packageJson:
          args.packageJsonFiles !== undefined
            ? { files: args.packageJsonFiles as string[] }
            : args.npmignore !== undefined
              ? { name: "mcp-audit-pkg" }
              : null,
      };
      const report = auditIgnoreDrift(bundle);
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
        },
      });
      return;
    }

    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
  };

  for await (const chunk of process.stdin) {
    const incoming = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    chunks.push(incoming);
    totalBuffered += incoming.byteLength;

    while (true) {
      const flat = flattenBuffer();
      const headerEnd = findHeaderEnd(flat);
      if (headerEnd === -1) {
        if (flat.byteLength > MAX_MCP_HEADER_BYTES) {
          send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "MCP header exceeds 16 KiB limit" } });
          return;
        }
        break;
      }

      const headerText = dec.decode(flat.subarray(0, headerEnd));
      const clMatches = [...headerText.matchAll(/^content-length:\s*(\d+)\s*$/gim)];
      if (clMatches.length !== 1) {
        send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid or duplicate Content-Length header" } });
        return;
      }
      const len = Number.parseInt(clMatches[0]![1]!, 10);
      if (!Number.isFinite(len) || len < 0 || len > MAX_MCP_BODY_BYTES) {
        send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Content-Length exceeds 4 MiB limit" } });
        return;
      }
      const bodyStart = headerEnd + 4;
      if (flat.byteLength < bodyStart + len) break;
      const bodyBytes = flat.subarray(bodyStart, bodyStart + len);
      consumePrefix(bodyStart + len);
      try {
        const parsed: unknown = JSON.parse(dec.decode(bodyBytes));
        await handleMessage(parsed);
      } catch {
        send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      }
    }
  }
}

async function emitOutput(report: DriftAuditReport, fmt: "text" | "json" | "sarif" | "otlp" | "receipt"): Promise<void> {
  if (fmt === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (fmt === "sarif") {
    console.log(JSON.stringify(buildSarifReport(report), null, 2));
  } else if (fmt === "otlp") {
    console.log(JSON.stringify(await buildOtlpTrace(report), null, 2));
  } else if (fmt === "receipt") {
    console.log(JSON.stringify(await signIgnoreDriftReceipt(report), null, 2));
  } else {
    console.log(formatTextReport(report));
  }
}

function printHelp(): void {
  console.log(`IgnoreDrift v${IGNOREDRIFT_VERSION} — Catch secrets .gitignore hides that Docker & npm ship

Usage:
  ignoredrift --version
  ignoredrift demo [--json|--sarif|--otlp|--receipt]
  ignoredrift scan [dir] [--dockerignore <relpath>] [--json|--sarif|--otlp|--receipt]
  ignoredrift mcp   (read-only JSON-RPC 2.0 MCP stdio server)

Exit codes:
  0 = CLEAN (no drift or secret leaks)
  1 = DRIFT_FOUND (secret leak or cross-surface ignore drift detected)
  2 = Usage / argument error
  3 = Fail-closed UNSUPPORTED_OR_BUDGET`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printHelp();
    process.exit(0);
  }
  if (args.includes("--version") || args.includes("-v")) {
    console.log(IGNOREDRIFT_VERSION);
    process.exit(0);
  }

  const cmd = args[0]!;
  let fmt: "text" | "json" | "sarif" | "otlp" | "receipt" = "text";
  if (args.includes("--json")) fmt = "json";
  else if (args.includes("--sarif")) fmt = "sarif";
  else if (args.includes("--otlp")) fmt = "otlp";
  else if (args.includes("--receipt")) fmt = "receipt";

  if (cmd === "mcp") {
    await runMcpServer();
    return;
  }

  if (cmd === "demo") {
    const reports = IGNOREDRIFT_PRESETS.slice(0, 3).map((p) => auditIgnoreDrift(p.bundle));
    if (fmt === "json") {
      console.log(JSON.stringify(reports, null, 2));
    } else if (fmt === "sarif") {
      console.log(JSON.stringify(buildSarifReport(reports[0]!), null, 2));
    } else if (fmt === "otlp") {
      console.log(JSON.stringify(await buildOtlpTrace(reports[0]!), null, 2));
    } else if (fmt === "receipt") {
      console.log(JSON.stringify(await signIgnoreDriftReceipt(reports[0]!), null, 2));
    } else {
      for (let i = 0; i < reports.length; i++) {
        console.log(`\n=== Preset #${i + 1}: ${IGNOREDRIFT_PRESETS[i]!.name} ===`);
        console.log(formatTextReport(reports[i]!));
      }
    }
    process.exit(0);
  }

  if (cmd === "scan") {
    let targetDir = ".";
    let customDockerignore: string | undefined;
    for (let i = 1; i < args.length; i++) {
      const a = args[i]!;
      if (a === "--dockerignore") {
        if (i + 1 >= args.length) {
          console.error("Missing value for --dockerignore");
          process.exit(2);
        }
        const val = args[++i]!;
        // RT-04: Reject empty or flag-like --dockerignore value!
        if (!val || val.trim() === "" || val.startsWith("--")) {
          console.error(`Invalid value for --dockerignore: '${val}'`);
          process.exit(2);
        }
        customDockerignore = val;
      } else if (a.startsWith("--")) {
        if (!["--json", "--sarif", "--otlp", "--receipt"].includes(a)) {
          console.error(`Unknown flag '${a}'`);
          process.exit(2);
        }
      } else {
        targetDir = a;
      }
    }

    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      console.error(`Directory not found: ${targetDir}`);
      process.exit(2);
    }

    const bundle = loadWorkspaceBundle(targetDir, customDockerignore);
    const report = auditIgnoreDrift(bundle);
    await emitOutput(report, fmt);
    process.exit(exitCodeForReport(report));
  }

  console.error(`Unknown command '${cmd}'. Run 'ignoredrift --help'.`);
  process.exit(2);
}

if (import.meta.main) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(2);
  });
}
