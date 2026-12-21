# rattle-lens [![CI](https://github.com/Aschere1/rattle-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/Aschere1/rattle-lens/actions/workflows/ci.yml)

**Deterministic AI-agent guardrail, contract regression differ, MCP server, and zero-build auditor for Anthropic's Rattle language.**

Live Workbench: **[https://rattle.sorencraft.com/](https://rattle.sorencraft.com/)**

> **Unofficial tool disclaimer:** `rattle-lens` is an independent MIT-licensed static analyzer (`v0.3.0`). It is **not** affiliated with Anthropic and does **not** replace Rattle's compiler, AnTT proof checking, or manual inspection of `NAME.verdict.axioms`.

---

## Why `rattle-lens`? (Especially When AI Writes Rattle)

Rattle is designed for a world where AI agents write both implementation and proofs, while humans review only the contracts. In practice, coding agents often optimize for passing checks via shortcuts documented in [`anthropics/rattle`](https://github.com/anthropics/rattle)'s own `THREAT_MODEL.md` and `THREAT_MODEL_DETAILS.md`:

- Writing `Some LIMIT` in a clause (binds a fresh variable matching **any** `Some(_)`)
- Calling `from_elem(0u8, !0)` or `out_of_memory()` (guaranteed OOM abort satisfies any `ensures`, even `#[total]`)
- Adding `proved = False`, `unproved = [...]`, or `rattle_join` in `BUILD.bazel`
- Dropping `always io` on non-`main` functions with `requires io` / `ensures io`
- Comparing opaque types (`Cell`, `Mutex`, `Atomic*`, `MaybeUninit`, `Weak`, `Waker`) with `≡`
- Declaring `extern` contracts as unchecked axioms

Asking another LLM to review those contracts introduces hallucinations. `rattle-lens` pairs AI coding agents with a **fast, deterministic, zero-API-cost referee** that runs in the browser, via local **stdio MCP**, inside **Claude Code `PostToolUse` hooks**, or in **GitHub Actions**.

---

## Quickstart

### 1. Local MCP Server (`--mcp`, zero runtime dependencies)

Add to your `.mcp.json` / Cursor / Claude Code / Codex MCP config (see [`examples/mcp-config.json`](./examples/mcp-config.json)):

```json
{
  "mcpServers": {
    "rattle-lens": {
      "command": "node",
      "args": ["/path/to/rattle-lens/bin/rattle-lens.mjs", "--mcp"]
    }
  }
}
```

Exposed tools:
- `audit_rattle_code` — audits an in-memory `.rt`/`.rs`/`BUILD.bazel`/`.antt` string and returns metrics, Markdown report, and an anti-cheat `ai_fix_prompt`.
- `audit_rattle_path` — recursively scans a local file or repository and evaluates `fail_on` (`critical` | `high` | `medium` | `none`).
- `humanize_rattle_contracts` — translates AnTT clauses, `#![total]`/`#[never_panics]` guarantees, `ghost` imports, and `unsafe impl` models into plain English.
- `diff_rattle_contracts` — compares `before_source` vs `after_source` to catch deleted `ensures`, dropped `#[total]`/`#[never_panics]`, stricter `requires`, new trust bypasses, and modified clauses requiring human review.

### 2. Claude Code Hook (`--hook`, auto-block cheating contracts)

Add to `.claude/settings.json` (see [`examples/claude-code-hooks.json`](./examples/claude-code-hooks.json)):

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "node /path/to/rattle-lens/bin/rattle-lens.mjs --hook --fail-on high"
          }
        ]
      }
    ]
  }
}
```

Every time the agent writes or edits a `.rt`, `.rs`, `.antt`, or `BUILD.bazel` file, `rattle-lens` audits it locally. If findings meet the threshold (`high` by default), it exits with code `2` and feeds the structured **anti-cheat fix prompt** directly back to the agent via `stderr`. Non-Rattle files exit `0` silently.

### 3. Browser Workbench (Zero Install)

Open **[https://rattle.sorencraft.com/](https://rattle.sorencraft.com/)** to inspect 5 built-in presets (`AI Traps`, `Vec<T>`, `exprc`, `Bank`, `BUILD.bazel`), load any public GitHub file URL client-side, or click **Copy AI Fix Prompt** right inside the `Findings` bar and **`AI & CI`** tab.

### 4. Local CLI (Node >= 20)

`bin/rattle-lens.mjs` is pre-bundled with zero runtime dependencies:

```bash
git clone https://github.com/Aschere1/rattle-lens.git
node rattle-lens/bin/rattle-lens.mjs path/to/repo --format prompt --fail-on high
node rattle-lens/bin/rattle-lens.mjs path/to/repo --format sarif > results.sarif
node rattle-lens/bin/rattle-lens.mjs --diff origin/main --fail-on high
node rattle-lens/bin/rattle-lens.mjs --diff-files before.rt after.rt --format markdown
```

Flags:
- `--format <text|json|markdown|prompt|sarif>` (default: `text`; `sarif` emits SARIF `2.1.0` for GitHub Code Scanning on full audits)
- `--fail-on <critical|high|medium|none>` (default: `none`; `high` in `--hook` mode)
- `--diff <ref|base..head>` — compare changed Rattle/Bazel/AnTT contracts against a git ref or commit range (follows tracked symlinks)
- `--diff-files <before> <after>` — compare two local files without Git
- `--mcp` — run stdio MCP server (JSON-RPC 2.0, 4 tools)
- `--hook` — run Claude Code `PostToolUse` hook reading JSON from `stdin`
- `--help` / `--version`

### 5. GitHub Action (Composite)

```yaml
name: rattle-lens audit
on: [pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Aschere1/rattle-lens@main
        with:
          path: '.'
          fail-on: 'critical'
          format: 'markdown'
```

The Markdown report prints to logs and appends directly to `$GITHUB_STEP_SUMMARY`.

---

## Threat-Model Rule Coverage (`RT-001`–`RT-012`)

Every rule maps directly to documented caveats in `anthropics/rattle/rattle/docs/`:

| Rule | Severity | What it detects | Threat Model Reference |
| :--- | :--- | :--- | :--- |
| `RT-001` | Critical / High | Foreign `extern` blocks (excluding `extern "Rattle"`), `extern fn` declarations without a body, and safe foreign functions without clauses | `THREAT_MODEL.md#with-foreign-code` |
| `RT-002` | Critical / Medium | `proved = False`, non-empty `unproved` / `unproved_tests`, `rattle_join`, `--unproved`, `checked=take`, and `.antt` proof `hole`/`sorry` | `THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees` |
| `RT-003` | High / Medium | `unsafe impl Owns` / `Model` (global representation models), `unsafe fn`, `unsafe impl`, and `unsafe { ... }` blocks | `THREAT_MODEL_DETAILS.md#contracts-that-mislead` |
| `RT-004` | High | Misleading AnTT patterns that silently bind fresh variables: `Some LIMIT`, `Some Color::Red`, `Some 1u8`, `x∷[]` | `THREAT_MODEL_DETAILS.md#contracts-that-mislead` |
| `RT-005` | Critical | Guaranteed OOM / abort evasion: `from_elem(..., !0)`, `from_elem(..., usize::MAX)`, `out_of_memory()` | `THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees` |
| `RT-006` | High | Non-`main` functions with `requires io` or `ensures io` missing `always io` (permits arbitrary IO) | `THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to` |
| `RT-007` | High | `const fn` with `requires` (does not bind constant callers) | `THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to` |
| `RT-008` | High | Equality on opaque types (`Cell`, `RefCell`, `Mutex`, `RwLock`, `Atomic*`, `MaybeUninit`, `Weak`, `Waker`) or `.new` in `requires` | `THREAT_MODEL_DETAILS.md#equality-can-say-less-than-it-does-in-code` |
| `RT-009` | High | `bytes_in` / `bytes_out` in IO clauses (misses `pwrite64` and reopened descriptors; prefer `Transfers`) | `THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to` |
| `RT-010` | High | `spec ... requires run ensures` (silently drops `#![total]`/`#![never_panics]`), `#[unconfined]`, and `unrestricted` in `Allows.antt` | `THREAT_MODEL_DETAILS.md#contracts-that-mislead` |
| `RT-011` | High / Medium | `#![dialect(Rust)]`, `ghost { ... }` imports, `rattle_logic` dependency lists, non-empty Bazel `axioms = [...]`, custom `.antt` `axiom`/`postulate`, and `unfold`/`search` outside `proofs/`/`lemmas/` | `THREAT_MODEL.md#what-is-trusted` |
| `RT-012` | Medium | Unconstrained `main()`, `prove!()` hints (not part of the theorem), and conditional `total_if`/`panics_only_if` obligations | `THREAT_MODEL_DETAILS.md#what-isnt-claimed` |

### Scoring

Starts at `100` and deducts per finding with per-severity caps: `critical -28` (cap `60`), `high -14` (cap `40`), `medium -5` (cap `25`), floored at `0`. Grades: `A >= 90`, `B >= 75`, `C >= 55`, `D < 55`.

---

## Real-World Corpus Audit

Tested across 4 public Rattle repositories on **2026-12-21** (`node scripts/corpus-audit.mjs`, full details & fixed false positives in [`CORPUS_AUDIT.md`](./CORPUS_AUDIT.md)):

| Repository | Scope | Commit | Files | Functions | Clauses | Crashes |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `anthropics/rattle` | `rattle/examples`, `rattle/library` | `3237c1496bb7` | 4,132 | 12,503 | 10,949 | **0** |
| `benelog/rattle-mark` | full repo | `7d1599381379` | 24 | 359 | 52 | **0** |
| `iluebbe/coilson` | full repo | `7d95ef46106d` | 35 | 50 | 34 | **0** |
| `oddurs/curdle` | full repo | `0bae322137ed` | 59 | 341 | 199 | **0** |

---

## Development

```bash
npm install
npm run build     # Typecheck + Vite web bundle (dist/) + esbuild CLI (bin/)
npm test          # Vitest unit, MCP stdio, hook mode & CLI integration suite
npm run dev       # Local Vite dev server
```

---

## Limitations (Honest Scope)

- `rattle-lens` is a **heuristic static parser and rule scanner** written in TypeScript. It does **not** run AnTT typechecking, resolve cross-module aliases, inspect macros, or verify compiled MIR/x86-64 output.
- Homoglyph identifiers, cross-crate renamed imports, and Bazel cache poisoning remain outside static single-file analysis.
- Passing `rattle-lens` with zero findings never proves soundness; always run real Rattle verdicts and review `NAME.verdict.axioms`.

## Attribution & License

- `rattle-lens` code is licensed under the **MIT License** (see [`LICENSE`](./LICENSE)).
- Upstream preset excerpts (`Vec<T>`, `exprc`, `Bank`, and the `BUILD.bazel` template base) are derived from [`anthropics/rattle`](https://github.com/anthropics/rattle) under the **Apache License 2.0**.
