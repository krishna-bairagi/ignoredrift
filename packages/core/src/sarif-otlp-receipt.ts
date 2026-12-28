/**
 * OASIS SARIF 2.1.0, W3C OTLP Traces, and WebCrypto Ed25519 `ignoredrift.receipt.v1`
 * (Zero Node `Buffer` — pure WebCrypto + Uint8Array, strict RFC 8785 JCS canonicalization,
 * strict domainPrefix & mandatory payload field enforcement for DomClamp Plane 13 interop!).
 */

import { IGNOREDRIFT_VERSION, type DriftAuditReport, type Severity } from "./types.ts";

const TEXT_ENCODER = new TextEncoder();
// RT-05: Strict lowercase 64-hex SHA-256 regex (rejects uppercase malleability!)
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const VALID_SURFACES = new Set<string>(["git", "docker", "npm"]);

export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number forbidden in JCS");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      items.push(i in value && value[i] !== undefined ? canonicalizeJcs(value[i]) : "null");
    }
    return `[${items.join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`).join(",")}}`;
  }
  throw new Error(`Unsupported JCS type: ${t}`);
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const raw = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
  const copy = new Uint8Array(raw.byteLength);
  copy.set(raw);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function base64ToBytesStrict(b64: string): Uint8Array {
  if (/[\s]/.test(b64) || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("Non-canonical Base64 encoding");
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  // RT-05: Strict canonical round-trip check rejects non-zero trailing pad bits!
  if (bytesToBase64(out) !== b64) {
    throw new Error("Non-canonical Base64 trailing pad bits");
  }
  return out;
}

function spkiDerToPem(der: Uint8Array): string {
  const b64 = bytesToBase64(der);
  const lines = b64.match(/.{1,64}/g) ?? [b64];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
}

function spkiPemToDer(pem: string): Uint8Array {
  // RT-05: Enforce single exact PEM header/footer envelope!
  const m = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PUBLIC KEY-----\r?\n?$/.exec(pem.trim());
  if (!m) throw new Error("Malformed SPKI PEM envelope");
  const compact = m[1]!.replace(/\r?\n/g, "");
  return base64ToBytesStrict(compact);
}

export async function generateEd25519KeyPair(): Promise<{
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyPem: string;
  keyFingerprint: string;
}> {
  const kp = (await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
  const keyFingerprint = await sha256Hex(spki);
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyPem: spkiDerToPem(spki),
    keyFingerprint,
  };
}

export interface IgnoreDriftReceiptPayload {
  schema: "ignoredrift.receipt.v1";
  toolVersion: string;
  issuedAt: string;
  status: string;
  analyzedSurfaces: string[];
  findingsCount: number;
  secretLeakCount: number;
  deadNegationCount: number;
  reportSha256: string;
}

const REQUIRED_PAYLOAD_KEYS = [
  "schema",
  "toolVersion",
  "issuedAt",
  "status",
  "analyzedSurfaces",
  "findingsCount",
  "secretLeakCount",
  "deadNegationCount",
  "reportSha256",
] as const;

const REQUIRED_PAYLOAD_KEY_SET = new Set<string>(REQUIRED_PAYLOAD_KEYS);

export interface IgnoreDriftSignedReceipt {
  schema: "ignoredrift.receipt.v1";
  domainPrefix: "ignoredrift.receipt.v1";
  payload: IgnoreDriftReceiptPayload;
  payloadSha256: string;
  signatureB64: string;
  publicKeyPem: string;
  keyFingerprint: string;
}

export async function signIgnoreDriftReceipt(
  report: DriftAuditReport,
  keyPair?: { privateKey: CryptoKey; publicKeyPem: string; keyFingerprint: string },
): Promise<IgnoreDriftSignedReceipt> {
  const kp = keyPair ?? (await generateEd25519KeyPair());
  const reportSha256 = await sha256Hex(canonicalizeJcs(report));
  const payload: IgnoreDriftReceiptPayload = {
    schema: "ignoredrift.receipt.v1",
    toolVersion: IGNOREDRIFT_VERSION,
    issuedAt: new Date().toISOString(),
    status: report.status,
    analyzedSurfaces: [...report.analyzedSurfaces],
    findingsCount: report.findingsCount,
    secretLeakCount: report.secretLeakCount,
    deadNegationCount: report.deadNegationCount,
    reportSha256,
  };
  const payloadSha256 = await sha256Hex(canonicalizeJcs(payload));
  const msg = TEXT_ENCODER.encode(`ignoredrift.receipt.v1:${payloadSha256}`);
  const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", kp.privateKey, msg);
  return {
    schema: "ignoredrift.receipt.v1",
    domainPrefix: "ignoredrift.receipt.v1",
    payload,
    payloadSha256,
    signatureB64: bytesToBase64(new Uint8Array(sigBuf)),
    publicKeyPem: kp.publicKeyPem,
    keyFingerprint: kp.keyFingerprint,
  };
}

export async function verifyIgnoreDriftReceipt(
  receipt: IgnoreDriftSignedReceipt,
  pinnedKeyFingerprint?: string,
  expectedReport?: DriftAuditReport,
): Promise<{ valid: boolean; reason?: string }> {
  try {
    if (!receipt || typeof receipt !== "object" || receipt.schema !== "ignoredrift.receipt.v1") {
      return { valid: false, reason: "Invalid receipt schema" };
    }
    if (receipt.domainPrefix !== "ignoredrift.receipt.v1") {
      return { valid: false, reason: `Invalid receipt domainPrefix '${String(receipt.domainPrefix)}'` };
    }
    if (!receipt.payload || typeof receipt.payload !== "object" || Array.isArray(receipt.payload)) {
      return { valid: false, reason: "Invalid receipt payload" };
    }
    const pObj = receipt.payload as unknown as Record<string, unknown>;
    for (const k of Object.keys(pObj)) {
      if (!REQUIRED_PAYLOAD_KEY_SET.has(k)) {
        return { valid: false, reason: `Unexpected forged payload field '${k}'` };
      }
    }
    for (const reqKey of REQUIRED_PAYLOAD_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(pObj, reqKey)) {
        return { valid: false, reason: `Missing required payload field '${reqKey}'` };
      }
    }
    if (
      receipt.payload.schema !== "ignoredrift.receipt.v1" ||
      typeof receipt.payload.toolVersion !== "string" ||
      receipt.payload.toolVersion.length === 0 ||
      typeof receipt.payload.issuedAt !== "string" ||
      !ISO8601_RE.test(receipt.payload.issuedAt) ||
      Number.isNaN(Date.parse(receipt.payload.issuedAt)) ||
      !["CLEAN", "DRIFT_FOUND", "UNSUPPORTED_OR_BUDGET"].includes(receipt.payload.status) ||
      !Array.isArray(receipt.payload.analyzedSurfaces) ||
      receipt.payload.analyzedSurfaces.length === 0 ||
      !receipt.payload.analyzedSurfaces.every((s) => typeof s === "string" && VALID_SURFACES.has(s)) ||
      new Set(receipt.payload.analyzedSurfaces).size !== receipt.payload.analyzedSurfaces.length ||
      !Number.isInteger(receipt.payload.findingsCount) ||
      receipt.payload.findingsCount < 0 ||
      !Number.isInteger(receipt.payload.secretLeakCount) ||
      receipt.payload.secretLeakCount < 0 ||
      receipt.payload.secretLeakCount > receipt.payload.findingsCount ||
      !Number.isInteger(receipt.payload.deadNegationCount) ||
      receipt.payload.deadNegationCount < 0 ||
      typeof receipt.payload.reportSha256 !== "string" ||
      !HEX64_RE.test(receipt.payload.reportSha256)
    ) {
      return { valid: false, reason: "Malformed payload field types or bounds" };
    }
    if (
      typeof receipt.keyFingerprint !== "string" ||
      typeof receipt.payloadSha256 !== "string" ||
      !HEX64_RE.test(receipt.keyFingerprint) ||
      !HEX64_RE.test(receipt.payloadSha256)
    ) {
      return { valid: false, reason: "Invalid lowercase 64-hex keyFingerprint or payloadSha256" };
    }
    if (pinnedKeyFingerprint !== undefined && !HEX64_RE.test(pinnedKeyFingerprint)) {
      return { valid: false, reason: "Invalid pinnedKeyFingerprint (must be lowercase 64-hex SHA-256)" };
    }

    const spki = spkiPemToDer(receipt.publicKeyPem);
    const derivedFp = await sha256Hex(spki);
    if (derivedFp !== receipt.keyFingerprint) {
      return { valid: false, reason: "keyFingerprint does not match SPKI publicKeyPem" };
    }
    if (pinnedKeyFingerprint !== undefined && derivedFp !== pinnedKeyFingerprint) {
      return { valid: false, reason: "Public key fingerprint does not match pinnedKeyFingerprint" };
    }
    // RT-05: Bind EVERY payload claim directly to expectedReport when provided!
    if (expectedReport !== undefined) {
      const expectedSha = await sha256Hex(canonicalizeJcs(expectedReport));
      if (expectedSha !== receipt.payload.reportSha256) {
        return { valid: false, reason: "payload.reportSha256 does not match expectedReport" };
      }
      if (
        receipt.payload.status !== expectedReport.status ||
        receipt.payload.toolVersion !== expectedReport.toolVersion ||
        receipt.payload.findingsCount !== expectedReport.findingsCount ||
        receipt.payload.secretLeakCount !== expectedReport.secretLeakCount ||
        receipt.payload.deadNegationCount !== expectedReport.deadNegationCount ||
        canonicalizeJcs(receipt.payload.analyzedSurfaces) !== canonicalizeJcs(expectedReport.analyzedSurfaces)
      ) {
        return { valid: false, reason: "Receipt payload claims diverge from expectedReport" };
      }
    }
    const recomputedHash = await sha256Hex(canonicalizeJcs(receipt.payload));
    if (recomputedHash !== receipt.payloadSha256) {
      return { valid: false, reason: "Payload SHA-256 mismatch (tampered payload)" };
    }
    const pubKey = await globalThis.crypto.subtle.importKey(
      "spki",
      new Uint8Array(spki),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const msg = TEXT_ENCODER.encode(`ignoredrift.receipt.v1:${recomputedHash}`);
    const sig = base64ToBytesStrict(receipt.signatureB64);
    if (sig.byteLength !== 64) {
      return { valid: false, reason: "Invalid Ed25519 signature byte length" };
    }
    const ok = await globalThis.crypto.subtle.verify("Ed25519", pubKey, new Uint8Array(sig), msg);
    return ok ? { valid: true } : { valid: false, reason: "Ed25519 signature verification failed" };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

function severityToSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

export function buildSarifReport(report: DriftAuditReport): Record<string, unknown> {
  const results = report.findings.map((f) => ({
    ruleId: f.kind,
    level: severityToSarifLevel(f.severity),
    message: {
      text: `${f.title}. ${f.explanation} Remediation: ${f.remediation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.sourceRule?.sourceFile ?? ".gitignore",
          },
          region: {
            startLine: f.sourceRule?.lineNumber ?? 1,
          },
        },
      },
    ],
    properties: {
      findingId: f.id,
      witnessPath: f.path,
      isDir: f.isDir,
      isLiveWorkspaceFile: f.isLiveWorkspaceFile,
      isSecretLike: f.isSecretLike,
      localReproCmd: f.localReproCmd,
    },
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "IgnoreDrift",
            version: IGNOREDRIFT_VERSION,
            informationUri: "https://github.com/krishna-bairagi/ignoredrift",
            rules: [
              { id: "DOCKER_ROOT_ANCHOR_LEAK", shortDescription: { text: "Docker root-anchored .dockerignore leaks nested file hidden by .gitignore" } },
              { id: "NPM_IGNORE_SHADOW_LEAK", shortDescription: { text: ".npmignore shadowed .gitignore, shipping hidden file in npm pack" } },
              { id: "GIT_DEAD_NEGATION", shortDescription: { text: "Dead !negation in .gitignore due to ancestor directory pruning" } },
              { id: "TRAILING_SLASH_FILE_DIR_DRIFT", shortDescription: { text: "Trailing-slash file vs directory drift between Git and Docker" } },
              { id: "NESTED_IGNORE_DRIFT", shortDescription: { text: "Nested .gitignore hides file that root .dockerignore ships" } },
              { id: "WHITESPACE_OR_ESCAPE_TRAP", shortDescription: { text: "Trailing unescaped whitespace or escape trap in ignore rule" } },
              { id: "CROSS_SURFACE_DRIFT", shortDescription: { text: "Cross-surface ignore-policy drift between Git, Docker, and npm" } },
            ],
          },
        },
        results,
      },
    ],
  };
}

export async function buildOtlpTrace(report: DriftAuditReport): Promise<Record<string, unknown>> {
  const hash = await sha256Hex(canonicalizeJcs(report));
  const traceId = hash.slice(0, 32);
  const rootSpanId = hash.slice(32, 48);
  const nowNs = BigInt(Date.now()) * 1_000_000n;
  const durNs = BigInt(Math.max(1, Math.round(report.elapsedMs * 1_000_000)));

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: "ignoredrift" } },
            { key: "service.version", value: { stringValue: IGNOREDRIFT_VERSION } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@ignoredrift/core", version: IGNOREDRIFT_VERSION },
            spans: [
              {
                traceId,
                spanId: rootSpanId,
                name: "ignoredrift.audit_policy_bundle",
                kind: 1,
                startTimeUnixNano: nowNs.toString(),
                endTimeUnixNano: (nowNs + durNs).toString(),
                attributes: [
                  { key: "ignoredrift.status", value: { stringValue: report.status } },
                  { key: "ignoredrift.findings_count", value: { intValue: String(report.findingsCount) } },
                  { key: "ignoredrift.secret_leak_count", value: { intValue: String(report.secretLeakCount) } },
                  { key: "ignoredrift.dead_negation_count", value: { intValue: String(report.deadNegationCount) } },
                  { key: "ignoredrift.rules_parsed", value: { intValue: String(report.totalRulesParsed) } },
                ],
                status: { code: report.status === "CLEAN" ? 1 : 2 },
              },
            ],
          },
        ],
      },
    ],
  };
}
