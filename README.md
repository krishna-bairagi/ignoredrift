# IgnoreDrift — Catch Secrets `.gitignore` Hides That Docker & npm Ship

> **Live Zero-Upload Offline Playground (`CSP connect-src 'none'`):** [https://ignoredrift-playground-krishna-bairagis-projects-3d510404.vercel.app](https://ignoredrift-playground-krishna-bairagis-projects-3d510404.vercel.app)

Every monorepo puts `.env` and `*.key` in `.gitignore`, assumes secrets are safe, and then silently ships them into production Docker images and published npm tarballs because **Git, Docker BuildKit, and `npm pack` do not share ignore semantics**:

1. **Docker Root-Anchoring Secret Leak:** Copying `.env` or `*.key` from `.gitignore` into `.dockerignore` only matches **context root** in Docker BuildKit (`github.com/moby/patternmatcher`) — **`apps/api/.env` and `certs/server.key` are silently uploaded into your Docker build context!**
2. **`.npmignore` Silently Nukes `.gitignore`:** Adding even a 1-line `.npmignore` (`tests/`) causes `npm pack` (`npm-packlist`) to **completely ignore `.gitignore`** — silently packing `.env`, `.env.local`, and `certs/server.key` into your published npm tarball unless gated by `package.json "files"`!
3. **Parent-Directory Pruning Dead `!Negation`:** Writing `*` followed by `!/src/app.ts` is **DEAD** in `.gitignore` (Git prunes `src/` and never descends), yet **LIVE** in `.dockerignore`!
4. **Trailing Slash `logs/` Drift:** In `.gitignore`, `logs/` matches **directories only** (keeps regular file `logs`). In Docker BuildKit, `filepath.Clean` strips `/`, silently excluding file `logs` too.
5. **Nested `apps/api/.gitignore` Monorepo Drift:** Teams hide `local-secrets.json` inside `apps/api/.gitignore`, while root `.dockerignore` forgets it and ships it anyway.

---

## 1-Command Install (SHA-256 Verified) & Local Repo Scan

```sh
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/ignoredrift/main/install.sh | sh

# Scan your current repository (supports nested .gitignore, nested .npmignore, .git/info/exclude, package.json)
ignoredrift scan .

# Scan using a Dockerfile-specific .dockerignore
ignoredrift scan . --dockerignore Dockerfile.prod.dockerignore

# Built-in 3-preset demo
ignoredrift demo
```

---

## 100% Real-Binary Verified Surfaces & Scope Honesty

Every single surface in IgnoreDrift v1.0 is cross-checked in GitHub Actions CI against the **actual upstream native binaries**:

| Surface | Modeled Files | Real Native Binary CI Oracle |
| :--- | :--- | :--- |
| **Git** | Root `.gitignore`, nested `**/.gitignore`, `.git/info/exclude` | Real `git check-ignore -v -z --stdin` (isolated config, parses `!` negation) |
| **Docker / BuildKit** | `.dockerignore` & `<Dockerfile>.dockerignore` | Real Go `github.com/moby/patternmatcher` (`MatchesOrParentMatches`) |
| **npm** | Root & nested `.npmignore`, `.gitignore` fallback, `package.json "files"` / `main` / `bin` / `browser`, npm builtins | Real `npm pack --dry-run --json --ignore-scripts` |

### Completeness & Fail-Closed Guarantees
- **Algorithm (`BOUNDED_POLICY_SYNTHESIS`):** Zero `$2^N$` automaton blowup and zero ReDoS (strict linear two-pointer intra-segment matching + polynomial DP for `**`). Priority-seeds secret-like live workspace files, targeted secret templates, and `!negation`/secret rules first. Every emitted leak is **100% sound (0% FPR on verified witnesses)**.
- **Fail-Closed Exit Code `3`:** Refuses symlink ignore files (including intermediate parent-dir symlinks), `> 500` rules per file, Windows drive paths, invalid Docker RE2 ranges/lone `!`, walk truncation, or truncated candidate pools with 0 findings (never returns a false `CLEAN`!).
- **macOS / Windows Friendly:** Case-insensitive filesystems emit a clear advisory warning instead of aborting with exit `3`.

---

## CI, SARIF 2.1.0, OTLP & Signed Receipts

```sh
# Emit OASIS SARIF 2.1.0 for GitHub Code Scanning
ignoredrift scan . --sarif > ignoredrift.sarif

# Emit W3C OTLP trace or WebCrypto Ed25519 receipt (ignoredrift.receipt.v1)
ignoredrift scan . --otlp > trace.json
ignoredrift scan . --receipt > ignoredrift.receipt.json

# Read-only JSON-RPC 2.0 MCP stdio server
ignoredrift mcp
```

---

## Verification & Pre-GA Staff Security Red-Team Audit

- **21/21 tests (`1,156` assertions, `0` failures)** in `1.7s`
- **Real 3-Binary Native CI Oracles:** `git check-ignore -v -z`, `npm pack --dry-run --json --ignore-scripts`, and Go `github.com/moby/patternmatcher` with **0 mismatches**
- **105/105 Hardened Benign Monorepo Policies:** **0.0% False Positive Rate**
- **12/12 Adversarial Cross-Surface Packaging & Ignore Traps:** **100% Recall**
- **500-iteration deterministic Mulberry32 property fuzzer** (zero crashes, bounded time)
- **16/16 Pre-GA Staff Security & Packaging Red-Team findings closed (`RT-01..RT-16`)** — including priority-seeded secret pool & fail-closed truncation, independent Docker+npm double-leak reporting, expanded secret detection (`.env.production.local`, `.npmrc`, `service-account*.json`, `*.p8`, `kubeconfig`), intermediate symlink escape refusal, strict canonical Base64/PEM receipt binding, hardened MCP JSON-RPC 2.0 framing, Git trailing `/**` non-pruning, Docker `filepath.Clean` + intra-segment `**` + Go RE2 `[!a]`, and exact `npm-packlist` nested/unanchored `"files"` parity.
- **Zero-dependency `@ignoredrift/core`**, **`45.4 KB` zero-`Buffer` offline browser bundle**, and **SLSA Build Provenance** releases.

---

## License

MIT © 2026 Krishna Bairagi
