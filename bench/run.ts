import { IGNOREDRIFT_PRESETS, auditIgnoreDrift } from "@ignoredrift/core";

const N = 200;
const preset0 = IGNOREDRIFT_PRESETS[0]!.bundle;
const t0 = performance.now();
for (let i = 0; i < N; i++) auditIgnoreDrift(preset0);
const avgMs = (performance.now() - t0) / N;

// Also benchmark a 450-rule monorepo policy to prove zero 2^N blowup!
const bigGit = Array.from({ length: 450 }, (_, i) => `pkg_${i}/tmp_${i}/*.log`).join("\n") + "\n.env\n*.key\n";
const bigDocker = Array.from({ length: 450 }, (_, i) => `**/pkg_${i}/tmp_${i}/*.log`).join("\n") + "\n.env\n";
const t1 = performance.now();
const bigRep = auditIgnoreDrift({
  gitignores: [{ path: ".gitignore", content: bigGit }],
  dockerignore: { path: ".dockerignore", content: bigDocker },
});
const bigMs = performance.now() - t1;

console.log(
  JSON.stringify({
    preset0AvgMs: Number(avgMs.toFixed(3)),
    monorepo450RulesMs: Number(bigMs.toFixed(3)),
    monorepo450Findings: bigRep.findingsCount,
    monorepo450Candidates: bigRep.candidatesEvaluated,
  }),
);
