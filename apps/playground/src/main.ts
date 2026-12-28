/**
 * IgnoreDrift Offline Browser Playground Controller
 * Zero innerHTML (strict DOM textContent/createElement), zero Buffer, zero network calls.
 */

import {
  IGNOREDRIFT_PRESETS,
  auditIgnoreDrift,
  buildSarifReport,
  signIgnoreDriftReceipt,
  verifyIgnoreDriftReceipt,
  type DriftAuditReport,
  type IgnorePolicyBundle,
} from "@ignoredrift/core";

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
};

const presetsBar = $<HTMLDivElement>("presets-bar");
const summaryStrip = $<HTMLDivElement>("summary-strip");
const edGitignore = $<HTMLTextAreaElement>("ed-gitignore");
const edDockerignore = $<HTMLTextAreaElement>("ed-dockerignore");
const edNpmignore = $<HTMLTextAreaElement>("ed-npmignore");
const edPkgFiles = $<HTMLInputElement>("ed-pkg-files");
const edNestedGit = $<HTMLTextAreaElement>("ed-nested-git");
const findingsContainer = $<HTMLDivElement>("findings-container");
const elapsedPill = $<HTMLSpanElement>("elapsed-pill");
const reproCode = $<HTMLPreElement>("repro-code");
const exportCard = $<HTMLElement>("export-card");
const exportTitle = $<HTMLHeadingElement>("export-title");
const exportCode = $<HTMLPreElement>("export-code");

let activePresetId = IGNOREDRIFT_PRESETS[0]!.id;
// RT-16: Track user edits so stale preset workspaceFiles never leak after editing!
let isDirty = false;
let lastReport: DriftAuditReport | null = null;
let debounceTimer: ReturnType<typeof setTimeout> | null = null;

function clearNode(node: HTMLElement): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function makeEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

function buildBundleFromEditors(): IgnorePolicyBundle {
  const gitignores = [{ path: ".gitignore", content: edGitignore.value }];
  if (edNestedGit.value.trim().length > 0) {
    gitignores.push({ path: "apps/api/.gitignore", content: edNestedGit.value });
  }
  const dockerText = edDockerignore.value;
  const npmText = edNpmignore.value;
  const pkgFilesList = edPkgFiles.value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const preset = !isDirty ? IGNOREDRIFT_PRESETS.find((p) => p.id === activePresetId) : undefined;
  const workspaceFiles = preset?.bundle.workspaceFiles;
  const basePkg = preset?.bundle.packageJson;

  return {
    gitignores,
    dockerignore: dockerText.trim().length > 0 ? { path: ".dockerignore", content: dockerText } : null,
    npmignores: npmText.trim().length > 0 ? [{ path: ".npmignore", content: npmText }] : [],
    packageJson:
      pkgFilesList.length > 0
        ? {
            name: basePkg?.name ?? "@acme/demo-pkg",
            ...(basePkg?.main ? { main: basePkg.main } : {}),
            ...(basePkg?.bin ? { bin: basePkg.bin } : {}),
            ...(basePkg?.browser ? { browser: basePkg.browser } : {}),
            files: pkgFilesList,
          }
        : npmText.trim().length > 0
          ? {
              name: basePkg?.name ?? "@acme/demo-pkg",
              ...(basePkg?.main ? { main: basePkg.main } : {}),
              ...(basePkg?.bin ? { bin: basePkg.bin } : {}),
              ...(basePkg?.browser ? { browser: basePkg.browser } : {}),
            }
          : null,
    workspaceFiles,
  };
}

function renderSummary(report: DriftAuditReport): void {
  clearNode(summaryStrip);
  const items: Array<{ val: string; lbl: string; tone?: "danger" | "ok" }> = [
    {
      val: report.status,
      lbl: `Surfaces: ${report.analyzedSurfaces.join(" / ").toUpperCase()}`,
      tone: report.status === "CLEAN" ? "ok" : "danger",
    },
    {
      val: String(report.secretLeakCount),
      lbl: "Secret Leaks Caught",
      tone: report.secretLeakCount > 0 ? "danger" : "ok",
    },
    {
      val: String(report.deadNegationCount),
      lbl: "Dead Git !Negations",
      tone: report.deadNegationCount > 0 ? "danger" : undefined,
    },
    {
      val: `${report.totalRulesParsed} / ${report.candidatesEvaluated}`,
      lbl: "Rules Parsed / Paths Checked",
    },
  ];

  for (const it of items) {
    const box = makeEl("div", `stat-box${it.tone ? ` ${it.tone}` : ""}`);
    box.appendChild(makeEl("div", "stat-val", it.val));
    box.appendChild(makeEl("div", "stat-lbl", it.lbl));
    summaryStrip.appendChild(box);
  }
}

function renderFindings(report: DriftAuditReport): void {
  clearNode(findingsContainer);
  elapsedPill.textContent = `${report.elapsedMs.toFixed(2)} ms · ${report.completenessMode}`;

  if (report.status === "UNSUPPORTED_OR_BUDGET") {
    const box = makeEl("div", "finding-row CRITICAL");
    box.appendChild(makeEl("div", "finding-title", "Fail-Closed: Unsupported Construct or Budget Hit (CLI Exit 3)"));
    for (const r of report.unsupportedReasons) {
      box.appendChild(makeEl("div", "finding-exp", r));
    }
    findingsContainer.appendChild(box);
    reproCode.textContent = "# Fix unsupported pattern or rule budget (>500 rules/file) and re-run.";
    return;
  }

  if (report.findings.length === 0) {
    findingsContainer.appendChild(
      makeEl(
        "div",
        "clean-banner",
        "CLEAN — Zero cross-surface leaks or dead negations detected across all active surfaces!",
      ),
    );
    reproCode.textContent =
      "curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/ignoredrift/main/install.sh | sh\nignoredrift scan .";
    return;
  }

  for (const f of report.findings) {
    const row = makeEl("div", `finding-row ${f.severity}`);

    const top = makeEl("div", "finding-top");
    top.appendChild(makeEl("span", "finding-path", `${f.path}${f.isDir ? "/" : ""}`));

    const pills = makeEl("div", "pills");
    pills.appendChild(
      makeEl("span", `pill ${f.severity === "CRITICAL" || f.severity === "HIGH" ? "pill-danger" : "pill-warn"}`, `${f.severity} · ${f.kind}`),
    );
    pills.appendChild(
      makeEl("span", `pill ${f.decisions.git.ignored ? "pill-muted" : "pill-ok"}`, `GIT: ${f.decisions.git.verdict}`),
    );
    if (f.decisions.docker) {
      pills.appendChild(
        makeEl("span", `pill ${!f.decisions.docker.ignored && f.decisions.git.ignored ? "pill-danger" : "pill-muted"}`, `DOCKER: ${f.decisions.docker.verdict}`),
      );
    }
    if (f.decisions.npm) {
      pills.appendChild(
        makeEl("span", `pill ${!f.decisions.npm.ignored && f.decisions.git.ignored ? "pill-danger" : "pill-muted"}`, `NPM: ${f.decisions.npm.verdict}`),
      );
    }
    top.appendChild(pills);

    row.appendChild(top);
    row.appendChild(makeEl("div", "finding-title", f.title));
    row.appendChild(makeEl("div", "finding-exp", f.explanation));
    row.appendChild(makeEl("div", "finding-fix", `Fix: ${f.remediation}`));
    findingsContainer.appendChild(row);
  }

  const first = report.findings[0]!;
  reproCode.textContent = `# Verify '${first.path}' locally:\n${first.localReproCmd}\n\n# Or scan your entire local repo:\ncurl -fsSL https://raw.githubusercontent.com/krishna-bairagi/ignoredrift/main/install.sh | sh && ignoredrift scan .`;
}

function runAuditNow(): void {
  const bundle = buildBundleFromEditors();
  lastReport = auditIgnoreDrift(bundle);
  renderSummary(lastReport);
  renderFindings(lastReport);
}

function scheduleAudit(): void {
  isDirty = true;
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(runAuditNow, 90);
}

function loadPreset(presetId: string): void {
  const preset = IGNOREDRIFT_PRESETS.find((p) => p.id === presetId) ?? IGNOREDRIFT_PRESETS[0]!;
  activePresetId = preset.id;
  isDirty = false;

  const rootGit = preset.bundle.gitignores.find((g) => g.path === ".gitignore");
  const nestedGit = preset.bundle.gitignores.find((g) => g.path !== ".gitignore");
  const rootNpm = (preset.bundle.npmignores ?? []).find((n) => n.path === ".npmignore");

  edGitignore.value = rootGit?.content ?? "";
  edNestedGit.value = nestedGit?.content ?? "";
  edDockerignore.value = preset.bundle.dockerignore?.content ?? "";
  edNpmignore.value = rootNpm?.content ?? "";
  edPkgFiles.value = preset.bundle.packageJson?.files?.join(", ") ?? "";

  for (const btn of presetsBar.querySelectorAll("button.preset-btn")) {
    btn.classList.toggle("active", btn.getAttribute("data-id") === preset.id);
  }
  runAuditNow();
}

function initPresets(): void {
  clearNode(presetsBar);
  for (const p of IGNOREDRIFT_PRESETS) {
    const btn = makeEl("button", "preset-btn", `${p.shortTag} — ${p.name}`);
    btn.type = "button";
    btn.setAttribute("data-id", p.id);
    btn.addEventListener("click", () => loadPreset(p.id));
    presetsBar.appendChild(btn);
  }
}

for (const inp of [edGitignore, edDockerignore, edNpmignore, edPkgFiles, edNestedGit]) {
  inp.addEventListener("input", scheduleAudit);
}

$<HTMLButtonElement>("btn-copy-repro").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(reproCode.textContent ?? "");
    $<HTMLButtonElement>("btn-copy-repro").textContent = "Copied!";
    setTimeout(() => {
      $<HTMLButtonElement>("btn-copy-repro").textContent = "Copy Verification Command";
    }, 1400);
  } catch {
    // Clipboard blocked in headless browser; text remains selectable in <pre>
  }
});

$<HTMLButtonElement>("btn-export-sarif").addEventListener("click", () => {
  if (!lastReport) runAuditNow();
  exportTitle.textContent = "OASIS SARIF 2.1.0 Report";
  exportCode.textContent = JSON.stringify(buildSarifReport(lastReport!), null, 2);
  exportCard.classList.remove("hidden");
});

$<HTMLButtonElement>("btn-sign-receipt").addEventListener("click", async () => {
  if (!lastReport) runAuditNow();
  const receipt = await signIgnoreDriftReceipt(lastReport!);
  const check = await verifyIgnoreDriftReceipt(receipt, receipt.keyFingerprint, lastReport!);
  exportTitle.textContent = `WebCrypto Ed25519 Receipt (verified=${String(check.valid)})`;
  exportCode.textContent = JSON.stringify({ verified: check.valid, receipt }, null, 2);
  exportCard.classList.remove("hidden");
});

$<HTMLButtonElement>("btn-close-export").addEventListener("click", () => {
  exportCard.classList.add("hidden");
});

initPresets();
loadPreset(IGNOREDRIFT_PRESETS[0]!.id);
