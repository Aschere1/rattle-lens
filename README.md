# rattle-lens

**Zero-build contract visualizer and threat-model auditor for Anthropic's Rattle language.**

Live Workbench: **[https://rattle.sorencraft.com/](https://rattle.sorencraft.com/)**

> **Unofficial tool disclaimer:** `rattle-lens` is an independent MIT-licensed static analyzer. It is **not** affiliated with Anthropic and does **not** replace Rattle's compiler, AnTT proof checking, or manual inspection of `NAME.verdict.axioms`.

---

## Why `rattle-lens`?

Building [`anthropics/rattle`](https://github.com/anthropics/rattle) from source requires an x86-64 Linux machine with AVX2, 32 GB RAM, and a multi-hour bootstrap. Worse, even when a Rattle program **passes proof checking**, its own `THREAT_MODEL.md` documents subtle ways a contract can still say far less than it appears to—or nothing at all.

`rattle-lens` runs **instantly in the browser, locally via Node, or in GitHub Actions** with zero compiler bootstrap required:

- **Visual Contract Inspector:** Highlights `requires`, `ensures`, `always io`, `total_if`, `panics_only_if`, `ghost { ... }` imports, and `unsafe impl Owns` models line by line.
- **Plain-English AnTT Humanizer:** Translates nested Unicode clauses (`≡`, `→`, `×`, `λ`, `record { now = x }`) into readable obligations.
- **12 Threat-Model Audit Rules (`RT-001`–`RT-012`):** Flags unchecked `extern` axioms, `proved = False` / `rattle_join`, vacuous `Some LIMIT` patterns, guaranteed OOM aborts (`from_elem(..., !0)`), missing `always io`, opaque `Cell`/`Mutex` equalities, and more.
- **Direct GitHub URL Loading:** Paste any `github.com/.../blob/...` URL in the web workbench to audit files client-side with zero server proxy.
- **PR-Ready Markdown & Composite Action:** Drops a formatted audit table into Pull Requests and `$GITHUB_STEP_SUMMARY`.

---

## Threat-Model Rule Coverage (`RT-001`–`RT-012`)

Every rule maps directly to documented caveats in `anthropics/rattle/rattle/docs/`:

| Rule | Severity | What it detects | Threat Model Reference |
| :--- | :--- | :--- | :--- |
| `RT-001` | Critical / High | `extern` blocks, `extern fn` declarations, and safe foreign functions without clauses (unchecked axioms; MIR-only verification) | `THREAT_MODEL.md#with-foreign-code` |
| `RT-002` | Critical / Medium | `proved = False`, `unproved = [...]`, `rattle_join`, `--unproved`, `checked=take`, and `.antt` proof `hole`/`sorry` | `THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees` |
| `RT-003` | High / Medium | `unsafe impl Owns` / `Model` (global representation models), `unsafe fn`, `unsafe impl`, and `unsafe { ... }` blocks | `THREAT_MODEL_DETAILS.md#contracts-that-mislead` |
| `RT-004` | High | Misleading AnTT patterns that silently bind fresh variables: `Some LIMIT`, `Some Color::Red`, `Some 1u8`, `x∷[]` | `THREAT_MODEL_DETAILS.md#contracts-that-mislead` |
| `RT-005` | Critical | Guaranteed OOM / abort evasion: `from_elem(..., !0)`, `from_elem(..., usize::MAX)`, `out_of_memory()` | `THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees` |
| `RT-006` | High | Non-`main` functions with `requires io` or `ensures io` missing `always io` (permits arbitrary IO) | `THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to` |
| `RT-007` | High | `const fn` with `requires` (does not bind constant callers) | `THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to` |
| `RT-008` | High | Equality on opaque types (`Cell`, `RefCell`, `Mutex`, `RwLock`, `Atomic*`, `MaybeUninit`, `Weak`, `Waker`) or `.new` in `requires` | `THREAT_MODEL_DETAILS.md#equality-can-say-less-than-it-does-in-code` |
| `RT-009` | High | `bytes_in` / `bytes_out` in IO clauses (misses `pwrite64` and reopened descriptors; prefer `Transfers`) | `THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to` |
| `RT-010` | High | `spec ... requires run ensures` (silently drops `#![total]`/`#![never_panics]`), `#[unconfined]`, and `unrestricted` in `Allows.antt` | `THREAT_MODEL_DETAILS.md#contracts-that-mislead` |
| `RT-011` | High / Medium | `#![dialect(Rust)]`, `ghost { ... }` imports, `rattle_logic` dependency lists, custom `.antt` `axiom`/`postulate`/`unfold`/`search` | `THREAT_MODEL.md#what-is-trusted` |
| `RT-012` | Medium | Unconstrained `main()`, `prove!()` hints (not part of the theorem), and conditional `total_if`/`panics_only_if` obligations | `THREAT_MODEL_DETAILS.md#what-isnt-claimed` |

### Scoring

Starts at `100` and deducts per finding with per-severity caps: `critical -28` (cap `60`), `high -14` (cap `40`), `medium -5` (cap `25`), floored at `0`. Grades: `A >= 90`, `B >= 75`, `C >= 55`, `D < 55`.

---

## Quickstart

### 1. Browser Workbench (Zero Install)

Open **[https://rattle.sorencraft.com/](https://rattle.sorencraft.com/)** and pick one of the 5 built-in presets (`AI Traps`, `Vec<T>`, `exprc`, `Bank`, `BUILD.bazel`), paste local code, or load any public GitHub file URL.

### 2. Local CLI (Node >= 20)

`bin/rattle-lens.mjs` is pre-bundled with zero runtime dependencies:

```bash
git clone https://github.com/Aschere1/rattle-lens.git
node rattle-lens/bin/rattle-lens.mjs path/to/repo --format markdown --fail-on critical
```

Flags:
- `--format <text|json|markdown>` (default: `text`)
- `--fail-on <critical|high|medium|none>` (default: `none`; exits with code `1` when threshold is met)
- `--help` / `--version`

### 3. GitHub Action (Composite)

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

## Development

```bash
npm install
npm test          # Vitest unit + CLI integration suite
npm run build     # Typecheck + Vite web bundle (dist/) + esbuild CLI (bin/)
npm run dev       # Local Vite dev server
```

---

## Limitations (Honest Scope)

- `rattle-lens` is a **heuristic static parser and rule scanner** written in TypeScript. It does **not** run AnTT typechecking, resolve cross-module aliases, inspect macros, or verify compiled MIR/x86-64 output.
- Built-in syntax edge cases such as homoglyph identifiers, cross-crate renamed imports, and Bazel cache poisoning remain outside static single-file analysis.
- Passing `rattle-lens` with zero findings never proves soundness; always run real Rattle verdicts and review `NAME.verdict.axioms`.

## Attribution & License

- `rattle-lens` code is licensed under the **MIT License** (see [`LICENSE`](./LICENSE)).
- Upstream preset excerpts (`Vec<T>`, `exprc`, `Bank`, and the `BUILD.bazel` template base) are derived from [`anthropics/rattle`](https://github.com/anthropics/rattle) under the **Apache License 2.0**.
