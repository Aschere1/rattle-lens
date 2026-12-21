# Real-World Corpus Audit (`rattle-lens v0.3.0`)

Date: **2026-12-21**  
Tool: `rattle-lens v0.3.0` (`bin/rattle-lens.mjs`, zero runtime dependencies)  
Reproduce locally:

```bash
npm run build
node scripts/corpus-audit.mjs
```

`scripts/corpus-audit.mjs` shallow-clones all 4 repositories into a temporary directory, audits every `.rt`, `.rs`, `.antt`, `BUILD.bazel`, and `.bzl` file, prints pinned commit SHAs and rule counts, and deletes the temp directory afterward.

> **Disclaimer:** `rattle-lens` is a heuristic static analyzer derived from `anthropics/rattle`'s `THREAT_MODEL.md` and `THREAT_MODEL_DETAILS.md`. Zero crashes or zero findings never proves soundness; real verification requires running Rattle's compiler on Linux and reading `NAME.verdict.axioms`.

---

## Summary Table

| Repository | Scope | Commit | Files Scanned | Functions Parsed | Clauses Parsed | Crashes | Findings (`C / H / M`) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| [`anthropics/rattle`](https://github.com/anthropics/rattle) | `rattle/examples`, `rattle/library` | `3237c1496bb7` | 4,132 | 12,503 | 10,949 | **0** | 5,798 (`211 / 1,943 / 3,644`) |
| [`benelog/rattle-mark`](https://github.com/benelog/rattle-mark) | full repo | `7d1599381379` | 24 | 359 | 52 | **0** | 11 (`2 / 0 / 9`) |
| [`iluebbe/coilson`](https://github.com/iluebbe/coilson) | full repo | `7d95ef46106d` | 35 | 50 | 34 | **0** | 8 (`0 / 0 / 8`) |
| [`oddurs/curdle`](https://github.com/oddurs/curdle) | full repo | `0bae322137ed` | 59 | 341 | 199 | **0** | 34 (`0 / 25 / 9`) |
| **Total** | **4 public repos** | — | **4,250** | **13,253** | **11,234** | **0** | **5,851 (`213 / 1,968 / 3,670`)** |

Runtime: ~17 seconds total (including network clone + full scan across 4,250 files).

---

## Rule Breakdown (per repository)

- **`anthropics/rattle` (`rattle/examples`, `rattle/library`)**:
  - `RT-001`: 1 critical, 1 high (`rattle/examples/zlib/benchmark/drivers/miniz_oxide.rs:18-19` — foreign `extern "C"` block with safe `allocate` lacking clauses)
  - `RT-002`: 168 critical (e.g. `proved = False` in refusal/test targets, non-empty `unproved = [...]` in `alloc`/`core` `BUILD.bazel`)
  - `RT-003`: 926 high (`unsafe fn`), 1,808 medium (`unsafe impl` / `unsafe {}`)
  - `RT-004`: **0** (zero false positives on real upstream contracts)
  - `RT-005`: 42 critical (includes legitimate capacity-guard aborts such as `rattle/examples/exprc/src/elf.rt:38`, `rattle/examples/ray_tracer/fast/src/node.rt:34`, and `rattle/library/alloc/src/alloc/by_layout.rt:70` — see note below)
  - `RT-007`: 66 high (e.g. `const fn unreachable_unchecked` and `assert_unchecked` in `rattle/library/core/src/hint.rt`)
  - `RT-009`: 4 high (`bytes_in` in `rattle/examples/zlib/cli/src/lib.rt:53-55` and `rattle/library/std/tests/system/streams/src/lib.rt:132`)
  - `RT-010`: 946 high (`#[unconfined]` CLI/IO helpers such as `exprc/cli/src/main.rt`)
  - `RT-011`: 416 medium (`rattle_logic` definitions and `ghost { ... }` imports)
  - `RT-012`: 1,420 medium (conditional `panics_only_if`/`total_if` and unconstrained `main()`)
- **`benelog/rattle-mark`**: `RT-002` critical: 2 (`BUILD.bazel:18, 27` `proved = False`), `RT-011` medium: 9 (`#![dialect(Rust)]`).
- **`iluebbe/coilson`**: `RT-011` medium: 8 (`ghost` spec imports in `coilson/src/number.rt`, `read.rt`, etc.).
- **`oddurs/curdle`**: `RT-010` high: 25 (`#[unconfined]` functions in `cli/src/main.rt`), `RT-011` medium: 6 (`ghost` imports), `RT-012` medium: 3 (`main()` and `panics_only_if { ⊤ }`).

### Note on `RT-005` (`out_of_memory()`) in real code
Spot-checking upstream `RT-005` hits confirmed that `exprc/src/elf.rt:38`, `ray_tracer/fast/src/node.rt:34`, and `alloc/src/alloc/by_layout.rt:70` use `out_of_memory()` intentionally inside overflow/allocation guards (`if ... { out_of_memory(); }`) or `handle_alloc_error`. `rattle-lens` intentionally keeps flagging them because even guarded OOM aborts satisfy `ensures` without running postconditions—reviewers should verify the guard condition itself cannot trigger on normal inputs.

---

## False Positives & Parser Gaps Caught and Fixed (`v0.3.0`)

Before running the full sweep, an initial probe across these 4 repositories uncovered real-world noise that is now fixed with regression tests in [`tests/analyzer.test.ts`](./tests/analyzer.test.ts):

1. **AnTT `unfold` / `search` inside proof files (`RT-011`)**: fired on normal proof scripts such as `anthropics/rattle/rattle/examples/exprc/logic/src/Proofs/Calls.antt:53` and `Loading.antt:109`. Now skipped inside `proofs/` and `lemmas/` directories while staying active in spec/definition files; inline `-- ...` AnTT comments are stripped before checking all rules.
2. **Plain Rust helper binaries (`RT-012`)**: fired on `benelog/rattle-mark/tools/batch/main.rs:5` and `iluebbe/coilson/cli/src/main.rs:42`, which are ordinary Rust CLI tools with zero Rattle attributes or contracts. Now `.rs` files require at least one Rattle marker before flagging unconstrained `main()`.
3. **Bazel inline comments, empty `unproved = []`, and `axioms = [...]`**: Bazel checks now strip inline `# ...` comments outside strings, inspect multi-line lists, ignore empty `unproved = []` / `unproved_tests = []`, and flag non-empty `axioms = [...]` as `RT-011` (`high`).
4. **`extern "Rattle"` blocks & exported `extern "C" fn` definitions (`RT-001`)**: `extern "Rattle" { ... }` uses Rattle's own ABI rather than foreign FFI, and `extern "C" fn foo(...) { ... }` with a Rattle body is an export rather than an unchecked import axiom. Both are no longer misreported as `RT-001`.
5. **Same-line attributes & scoped function names**: `parseAttributesBefore` now parses multiple `#[...]` attributes on one line (e.g. `#[inline] #[total]`), and `ParsedFunction.qualifiedName` now tracks enclosing `mod` / `trait` / `impl` scopes (used by `--diff` to avoid collisions across methods with identical names).
6. **AnTT inline comments inside Rattle clauses**: `stripAnttCommentsAndStrings` now runs on clause bodies before `RT-004`, `RT-008`, and `RT-009` checks so commented-out examples inside contracts never trigger alerts.

---

## Known Blind Spots (Honest Scope)

- **Cross-module aliasing & imports**: Renamed constants/types via `use` are not resolved across files.
- **Macros**: Contract patterns generated inside Rust/Rattle macros are not expanded.
- **Semantic equivalence in `--diff`**: When a clause's normalized text changes (e.g. `result > 0` → `result >= 1`), `--diff` reports `CLAUSE_MODIFIED` (`needs human check`) rather than guessing whether it got stronger or weaker.
- **Homoglyph / Unicode identifiers**: Visual lookalike identifiers are not detected.
- **Conditional/guarded OOM classification**: `RT-005` flags `out_of_memory()` inside `if` guards identically to unconditional calls; human review must inspect whether the guard is reachable.
- **Build-system semantics**: Custom Bazel macros wrapping `rattle_library` or indirect proof caching flags are not evaluated.
