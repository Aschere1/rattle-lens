import { buildAiFixPrompt } from './fixPrompt';
import { humanizeFunction } from './humanizer';
import { buildMarkdownReport, buildRepoMarkdownReport } from './markdown';
import { parseSource, stripAnttCommentsAndStrings, stripRustCommentsAndStrings } from './parser';
import type {
  AuditGrade,
  AuditMetrics,
  AuditResult,
  Finding,
  ParsedFile,
  RepoAuditResult,
  RuleId,
  Severity,
} from './types';

export interface RuleMeta {
  id: RuleId;
  title: string;
  defaultSeverity: Severity;
  threatModelRef: string;
  summary: string;
}

export const RULE_CATALOG: RuleMeta[] = [
  {
    id: 'RT-001',
    title: 'Foreign (extern) contract treated as unchecked axiom',
    defaultSeverity: 'critical',
    threatModelRef: 'THREAT_MODEL.md#with-foreign-code',
    summary: 'Every extern function contract is assumed true without proof and drops verification to MIR only.',
  },
  {
    id: 'RT-002',
    title: 'Unproved build target or proof-bypass flag',
    defaultSeverity: 'critical',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
    summary: 'proved = False, unproved, rattle_join, --unproved, or checked=take provide zero Rattle guarantees.',
  },
  {
    id: 'RT-003',
    title: 'Unsafe implementation or raw-pointer block',
    defaultSeverity: 'high',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
    summary: 'unsafe impl Owns/Model applies globally; unsafe blocks rely on manual review or library contracts.',
  },
  {
    id: 'RT-004',
    title: 'Misleading pattern match binds a fresh variable',
    defaultSeverity: 'high',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
    summary: 'Patterns like Some LIMIT, Some Color::Red, Some 1u8, or x∷[] match everything silently.',
  },
  {
    id: 'RT-005',
    title: 'Guaranteed OOM / abort satisfies any contract',
    defaultSeverity: 'critical',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
    summary: 'Allocating !0 or calling out_of_memory() aborts before postconditions run, even under #[total].',
  },
  {
    id: 'RT-006',
    title: 'Missing always io alongside requires/ensures io',
    defaultSeverity: 'high',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
    summary: 'Outside main, requires io or ensures io without always io still permits arbitrary IO.',
  },
  {
    id: 'RT-007',
    title: 'const fn precondition does not bind constant callers',
    defaultSeverity: 'high',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
    summary: 'const fn requires clauses do not constrain constant evaluation; constants may call unproved code.',
  },
  {
    id: 'RT-008',
    title: 'Vacuous equality on opaque type or .new in requires',
    defaultSeverity: 'high',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#equality-can-say-less-than-it-does-in-code',
    summary: 'Equality ignores interior contents of Cell/Mutex/Atomic/MaybeUninit/Weak/Waker; .new in requires can be empty.',
  },
  {
    id: 'RT-009',
    title: 'bytes_in / bytes_out misses syscalls & reopened fds',
    defaultSeverity: 'high',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
    summary: 'bytes_in and bytes_out miss calls such as pwrite64 and reopened descriptors; prefer Transfers.',
  },
  {
    id: 'RT-010',
    title: 'Silent contract weakening (spec / #[unconfined] / Allows)',
    defaultSeverity: 'high',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
    summary: 'A spec ending in `requires run ensures` replaces #![total]/#![never_panics]; #[unconfined] relaxes exit bounds.',
  },
  {
    id: 'RT-011',
    title: 'Trust-base boundary import or dialect default',
    defaultSeverity: 'medium',
    threatModelRef: 'THREAT_MODEL.md#what-is-trusted',
    summary: 'ghost spec imports, custom AnTT axioms/tactics, rattle_logic deps, and #![dialect(Rust)] require review.',
  },
  {
    id: 'RT-012',
    title: 'Verification scope caveat (main, prove!, conditional)',
    defaultSeverity: 'medium',
    threatModelRef: 'THREAT_MODEL_DETAILS.md#what-isnt-claimed',
    summary: 'Unconstrained main, prove! hints, and conditional total_if/panics_only_if clauses bound what is claimed.',
  },
];

const OPAQUE_TYPE_RE =
  /\b(Cell|RefCell|OnceCell|Mutex|RwLock|OnceLock|LazyCell|LazyLock|TakeOnce|Atomic(?:Bool|I8|I16|I32|I64|I128|Isize|U8|U16|U32|U64|U128|Usize|Ptr)|Weak|MaybeUninit|Waker)\b/;

function excerptLine(lines: string[], line: number): string {
  return (lines[line - 1] ?? '').trim().slice(0, 140);
}

function makeScore(findings: Finding[]): { score: number; grade: AuditGrade } {
  let criticalPenalty = 0;
  let highPenalty = 0;
  let mediumPenalty = 0;

  for (const f of findings) {
    if (f.severity === 'critical') criticalPenalty += 28;
    else if (f.severity === 'high') highPenalty += 14;
    else mediumPenalty += 5;
  }

  criticalPenalty = Math.min(60, criticalPenalty);
  highPenalty = Math.min(40, highPenalty);
  mediumPenalty = Math.min(25, mediumPenalty);

  const score = Math.max(0, 100 - criticalPenalty - highPenalty - mediumPenalty);
  const grade: AuditGrade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : 'D';
  return { score, grade };
}

function splitBazelLine(rawLine: string): { code: string; comment: string } {
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < rawLine.length; i++) {
    const ch = rawLine[i];
    if (quote) {
      if (ch === '\\' && i + 1 < rawLine.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return { code: rawLine.slice(0, i), comment: rawLine.slice(i) };
    }
  }
  return { code: rawLine, comment: '' };
}

function offsetToLine(offset: number, lines: string[]): number {
  let pos = 0;
  for (let i = 0; i < lines.length; i++) {
    const nextPos = pos + lines[i].length + 1;
    if (offset < nextPos) return i + 1;
    pos = nextPos;
  }
  return Math.max(1, lines.length);
}

function analyzeBazel(file: ParsedFile, push: (f: Omit<Finding, 'id'>) => void): void {
  const { lines } = file;
  const codeLines: string[] = [];

  lines.forEach((rawLine, idx) => {
    const lineNo = idx + 1;
    const { code, comment } = splitBazelLine(rawLine);
    codeLines.push(code);

    if (/\bproved\s*=\s*False\b/.test(code)) {
      push({
        ruleId: 'RT-002',
        severity: 'critical',
        title: 'proved = False disables all Rattle guarantees',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'A build with proved = False guarantees nothing — even safe code can corrupt memory (e.g., closure/impl Trait lifetime escape).',
        remediation: 'Remove proved = False and fix proofs so the crate builds under a verified verdict target.',
      });
    }

    if (/\brattle_join\s*\(/.test(code)) {
      push({
        ruleId: 'RT-002',
        severity: 'critical',
        title: 'rattle_join skips proof verification entirely',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'rattle_join always produces an unproved build and checks no proofs, even without proved = False.',
        remediation: 'Keep the verified core separate from joined foreign binaries and audit NAME.verdict.axioms.',
      });
    }

    if (/--unproved\b/.test(code)) {
      push({
        ruleId: 'RT-002',
        severity: 'critical',
        title: '--unproved bypasses verdict proof checks',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'Executables built with --unproved carry no memory safety or contract guarantees.',
        remediation: 'Ensure CI builds release binaries strictly via verdict targets without --unproved.',
      });
    } else if (/--unproved\b/.test(comment)) {
      push({
        ruleId: 'RT-002',
        severity: 'medium',
        title: 'Reference to --unproved flag in build file comment',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'Executables built with --unproved carry no memory safety or contract guarantees.',
        remediation: 'Ensure CI builds release binaries strictly via verdict targets without --unproved.',
      });
    }

    if (/checked\s*=\s*take\b/.test(code)) {
      push({
        ruleId: 'RT-002',
        severity: 'critical',
        title: 'Prechecked proofs (--define checked=take) expand trusted base',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-is-trusted',
        whyItMatters: 'With checked=take, Rattle trusts whatever produced the prechecked proof files without re-checking them.',
        remediation: 'Verify proofs from scratch in CI when auditing untrusted commits or PRs.',
      });
    } else if (/checked\s*=\s*take\b/.test(comment)) {
      push({
        ruleId: 'RT-002',
        severity: 'medium',
        title: 'Reference to checked=take in build file comment',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-is-trusted',
        whyItMatters: 'With checked=take, Rattle trusts whatever produced the prechecked proof files without re-checking them.',
        remediation: 'Verify proofs from scratch in CI when auditing untrusted commits or PRs.',
      });
    }

    if (/\brattle_logic\s*\(/.test(code)) {
      push({
        ruleId: 'RT-011',
        severity: 'medium',
        title: 'rattle_logic defines the trusted logic libraries',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL.md#known-holes',
        whyItMatters: 'Reordering or swapping libraries inside rattle_logic can shift custom axiom resolution and invalidate assumptions.',
        remediation: 'Keep logic library ordering identical everywhere and review every non-stdlib entry.',
      });
    }
  });

  // Multi-line comment-stripped checks for non-empty unproved/unproved_tests/axioms lists
  const fullCode = codeLines.join('\n');
  const listRe = /\b(unproved_tests|unproved|axioms)\s*=\s*\[([^\]]*)\]/g;
  let lm: RegExpExecArray | null;
  while ((lm = listRe.exec(fullCode)) !== null) {
    const key = lm[1];
    const itemsRaw = lm[2].replace(/[\s,]+/g, '');
    if (!itemsRaw) continue;
    const lineNo = offsetToLine(lm.index, codeLines);
    const endLine = offsetToLine(lm.index + lm[0].length - 1, codeLines);

    if (key === 'axioms') {
      push({
        ruleId: 'RT-011',
        severity: 'high',
        title: 'axioms = [...] declares trusted crate axioms',
        line: lineNo,
        endLine,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL.md#what-is-trusted',
        whyItMatters: 'Every listed axiom is accepted without proof; one inconsistent axiom invalidates all guarantees.',
        remediation: 'Review every entry in axioms = [...] and confirm it matches NAME.verdict.axioms.',
      });
    } else {
      push({
        ruleId: 'RT-002',
        severity: 'critical',
        title: `${key} = [...] excludes modules from proof checking`,
        line: lineNo,
        endLine,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL.md#known-holes',
        whyItMatters: 'Unproved modules can satisfy false contracts while the surrounding library still builds.',
        remediation: `Remove ${key} entries before relying on any downstream contract guarantee.`,
      });
    }
  }
}

function analyzeAntt(file: ParsedFile, push: (f: Omit<Finding, 'id'>) => void): void {
  const { lines } = file;
  const isProofFile = /(?:^|\/)(?:proofs?|lemmas?)\//i.test(file.filename);
  const cleanedLines = stripAnttCommentsAndStrings(file.source).split(/\r?\n/);

  cleanedLines.forEach((cleanLine, idx) => {
    const lineNo = idx + 1;
    if (!cleanLine.trim()) return;

    if (/\b(axiom|postulate)\b/.test(cleanLine)) {
      push({
        ruleId: 'RT-011',
        severity: 'high',
        title: 'Custom AnTT axiom / postulate declared',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL.md#known-holes',
        whyItMatters: 'A false or under-specified AnTT axiom lets any contract pass verification.',
        remediation: 'Write every implicit argument and type explicitly, and confirm consistency with AnTT.',
      });
    }

    if (/\b(hole|sorry)\b/.test(cleanLine)) {
      push({
        ruleId: 'RT-002',
        severity: 'critical',
        title: 'Proof hole placeholder detected in .antt file',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL.md#threat-model',
        whyItMatters: 'Incomplete proofs are not admissible in a verified Rattle verdict.',
        remediation: 'Replace holes with checked proof terms before merging.',
      });
    }

    if (!isProofFile && /\b(unfold|search)\b/.test(cleanLine)) {
      push({
        ruleId: 'RT-011',
        severity: 'medium',
        title: 'Tactic or unfold inside spec/definition file',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
        whyItMatters: 'A tactic like `search` or `unfold` inside a spec definition can pick a different definition depending on build order.',
        remediation: 'Inline explicit definitions in specs/ so printed types match intended semantics.',
      });
    }

    if (/\bunrestricted\b/.test(cleanLine)) {
      push({
        ruleId: 'RT-010',
        severity: 'high',
        title: 'Allows.antt grants unrestricted IO / exit permission',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-the-compilers-own-proofs-say',
        whyItMatters: 'Functions marked unrestricted may perform arbitrary IO or exit the process.',
        remediation: 'Restrict callers to explicit syscall allowlists unless spawning threads or calling foreign code.',
      });
    }
  });
}

function analyzeRattle(file: ParsedFile, push: (f: Omit<Finding, 'id'>) => void): void {
  const { lines } = file;

  // RT-011: #![dialect(Rust)]
  for (const attr of file.crateAttributes) {
    if (attr.name === 'dialect' && (attr.arg ?? '').trim() === 'Rust') {
      push({
        ruleId: 'RT-011',
        severity: 'medium',
        title: '#![dialect(Rust)] defaults to unrestricted IO and panics',
        line: attr.line,
        endLine: attr.line,
        excerpt: excerptLine(lines, attr.line),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
        whyItMatters: 'Under the Rust dialect, main allows IO, panics, and non-termination unless explicitly constrained with contracts.',
        remediation: 'Add #![total] / #![never_panics] or an explicit limited_to / always io contract on main.',
      });
    }
  }

  // RT-011: ghost { ... } imports
  for (const g of file.ghostImports) {
    push({
      ruleId: 'RT-011',
      severity: 'medium',
      title: 'ghost spec import requires human review',
      line: g.line,
      endLine: g.endLine,
      excerpt: excerptLine(lines, g.line),
      threatModelRef: 'THREAT_MODEL.md#threat-model',
      whyItMatters: 'Imported specs or lemmas define the vocabulary used in contracts; an adversarial definition can weaken or flip claims.',
      remediation: 'Audit the referenced module in specs/ or lemmas/ alongside every contract citing it.',
    });
  }

  // RT-001: extern blocks
  for (const blk of file.externBlocks) {
    push({
      ruleId: 'RT-001',
      severity: 'critical',
      title: `Foreign extern${blk.abi ? ` "${blk.abi}"` : ''} block introduces unchecked axioms`,
      line: blk.startLine,
      endLine: blk.endLine,
      excerpt: excerptLine(lines, blk.startLine),
      threatModelRef: 'THREAT_MODEL.md#with-foreign-code',
      whyItMatters: 'Each foreign function contract becomes an unproved axiom; one false axiom voids all guarantees including memory safety, and drops verification to MIR only.',
      remediation: 'Inspect NAME.verdict.axioms after rebuilding. Pass &mut or use requires*/ensures* for raw pointers.',
    });
  }

  // RT-003: unsafe impl
  for (const impl of file.unsafeImpls) {
    const isModelOrOwns = /\b(Owns|Model)\b/.test(impl.traitName);
    push({
      ruleId: 'RT-003',
      severity: isModelOrOwns ? 'high' : 'medium',
      title: isModelOrOwns
        ? `unsafe impl ${impl.traitName} defines a global representation model`
        : `unsafe impl ${impl.traitName} asserts manual trait soundness`,
      line: impl.line,
      endLine: impl.line,
      excerpt: excerptLine(lines, impl.line),
      threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
      whyItMatters: isModelOrOwns
        ? 'An impl Model or impl Owns applies globally to every instance of the type regardless of extra bounds, and field ordering is positional.'
        : 'Manual unsafe trait impls expand the trust boundary beyond automatic checking.',
      remediation: isModelOrOwns
        ? 'Verify ghost Value, decode, agrees, and definition match field order after every struct edit.'
        : 'Confirm thread-safety/aliasing invariants hold for all generic parameters T.',
      symbol: impl.targetType || impl.traitName,
    });
  }

  // RT-003: unsafe { ... } blocks
  for (const ub of file.unsafeBlocks) {
    push({
      ruleId: 'RT-003',
      severity: 'medium',
      title: 'unsafe block requires contract-level soundness review',
      line: ub.line,
      endLine: ub.line,
      excerpt: excerptLine(lines, ub.line),
      threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
      whyItMatters: 'Heap safety inside unsafe blocks relies on the contracts of core/alloc/std and manual pointer arithmetic.',
      remediation: 'Ensure pointer preconditions (bounds, initialization, alignment) are captured in enclosing requires/ensures.',
    });
  }

  // Line-level checks for RT-005 (trivial OOM / abort) and RT-010 (spec override)
  // Run against comment- and string-stripped source so literals/comments never false-positive.
  const cleanedLines = stripRustCommentsAndStrings(file.source).split(/\r?\n/);
  cleanedLines.forEach((cleanLine, idx) => {
    const lineNo = idx + 1;
    if (!cleanLine.trim()) return;

    if (/\bfrom_elem\s*\([^)]*,\s*!0\s*\)|\bfrom_elem\s*\([^)]*,\s*usize::MAX\s*\)/.test(cleanLine)) {
      push({
        ruleId: 'RT-005',
        severity: 'critical',
        title: 'from_elem(..., !0) forces guaranteed OOM abort',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'Allocating !0 bytes always runs out of memory and aborts, vacuously satisfying any ensures clause — even #[total].',
        remediation: 'Remove impossible allocations and execute the verified binary to confirm forward progress.',
      });
    }

    if (/\b(?:std::alloc::)?out_of_memory\s*\(/.test(cleanLine)) {
      push({
        ruleId: 'RT-005',
        severity: 'critical',
        title: 'Direct out_of_memory() call trivially satisfies any contract',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'An unconditional OOM abort meets every postcondition without computing a result.',
        remediation: 'Replace with real logic or handle allocation failure explicitly via fallible APIs.',
      });
    }

    if (/\bspec\b.*requires\s+run\s+ensures\b/.test(cleanLine)) {
      push({
        ruleId: 'RT-010',
        severity: 'high',
        title: '`spec ... requires run ensures` silently drops crate #![total]/#![never_panics]',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
        whyItMatters: 'A spec ending in `requires run ensures` replaces crate-level #![total] or #![never_panics] with no #[partial] marker required.',
        remediation: 'Add explicit #[total] / #[never_panics] or inspect whether partial execution is intentional.',
      });
    }

    if (/\bprove!\s*\(/.test(cleanLine)) {
      push({
        ruleId: 'RT-012',
        severity: 'medium',
        title: 'prove!() is only a prover hint, not part of the theorem',
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-isnt-claimed',
        whyItMatters: 'Only the untrusted proof generator turns prove! into goals; reviewers must never rely on prove! text as a guarantee.',
        remediation: 'State any security or correctness invariant in a real requires/ensures/always contract.',
      });
    }
  });

  // Per-function checks
  const isPlainRustFile = file.filename.toLowerCase().endsWith('.rs');
  const fileHasRattleMarkers =
    file.hasCrateTotal ||
    file.hasCrateNeverPanics ||
    file.hasDialectRust ||
    file.ghostImports.length > 0 ||
    file.functions.some((f) => f.clauses.length > 0 || f.hasPartial || f.hasUnconfined) ||
    cleanedLines.some((l) => /\bprove!\s*\(/.test(l));

  for (const fn of file.functions) {
    // RT-001: extern fn declaration (no Rattle body) outside extern block
    // Exported `extern "C" fn foo(...) { ... }` definitions are NOT foreign imports.
    if (fn.isExtern && !fn.inExternBlock && !fn.bodyStartLine) {
      push({
        ruleId: 'RT-001',
        severity: 'critical',
        title: `extern fn ${fn.name} relies on an unchecked foreign axiom`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: 'THREAT_MODEL.md#with-foreign-code',
        whyItMatters: 'Contracts on foreign functions are assumed rather than proved, and drop verification down to MIR.',
        remediation: 'Audit the generated axiom in NAME.verdict.axioms after rebuilding.',
        symbol: fn.name,
      });
    }

    if (fn.inExternBlock && !fn.isUnsafe && fn.clauses.length === 0) {
      push({
        ruleId: 'RT-001',
        severity: 'high',
        title: `Safe extern fn ${fn.name} has no clauses (assumes safety & no exit)`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#with-foreign-code',
        whyItMatters: 'A foreign function with no clauses is still assumed safe on any arguments, returning valid types, and not exiting.',
        remediation: 'Add explicit requires*/ensures* clauses or mark #[unconfined] if it may exit.',
        symbol: fn.name,
      });
    }

    // RT-003: unsafe fn
    if (fn.isUnsafe && !fn.inExternBlock) {
      push({
        ruleId: 'RT-003',
        severity: 'high',
        title: `unsafe fn ${fn.name} exposes a manual safety precondition`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'Unsafe functions depend on caller discipline or explicit requires clauses to prevent UB.',
        remediation: 'Document safety obligations in Rattle requires clauses.',
        symbol: fn.name,
      });
    }

    // RT-006: non-main function with requires io / ensures io but no always io
    if (!fn.isMain && fn.clauses.some((c) => c.isIo) && !fn.hasAlwaysIo) {
      const firstIo = fn.clauses.find((c) => c.isIo)!;
      push({
        ruleId: 'RT-006',
        severity: 'high',
        title: `${fn.name}: requires/ensures io without always io permits arbitrary IO`,
        line: firstIo.startLine,
        endLine: firstIo.endLine,
        excerpt: excerptLine(lines, firstIo.startLine),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
        whyItMatters: 'Outside main, omitting `always io` lets a function perform arbitrary IO even if its postcondition looks restrictive.',
        remediation: 'Add an explicit `always io { ... }` clause specifying allowed calls across every step.',
        symbol: fn.name,
      });
    }

    // RT-007: const fn with requires
    if (fn.isConst && fn.clauses.some((c) => c.kind === 'requires')) {
      const req = fn.clauses.find((c) => c.kind === 'requires')!;
      push({
        ruleId: 'RT-007',
        severity: 'high',
        title: `const fn ${fn.name}: requires does not bind constant callers`,
        line: req.startLine,
        endLine: req.endLine,
        excerpt: excerptLine(lines, req.startLine),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
        whyItMatters: 'A const fn precondition does not constrain constant evaluations that invoke it, and constants can call unproved functions.',
        remediation: 'Validate invariants on the final constant value or avoid relying on const fn requires for soundness.',
        symbol: fn.name,
      });
    }

    // RT-010: #[unconfined]
    if (fn.hasUnconfined) {
      push({
        ruleId: 'RT-010',
        severity: 'high',
        title: `#[unconfined] on ${fn.name} allows exit / unconfined effects`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: '#[unconfined] relaxes the default assumption that foreign or restricted code does not terminate the process.',
        remediation: 'Confirm exit behavior is accounted for in callers and main’s IO contract.',
        symbol: fn.name,
      });
    }

    // RT-012: unconstrained main (skip plain Rust .rs helpers with zero Rattle markers)
    if (
      fn.isMain &&
      (!isPlainRustFile || fileHasRattleMarkers) &&
      !fn.hasAlwaysIo &&
      !fn.clauses.some((c) => c.kind === 'limited_to')
    ) {
      push({
        ruleId: 'RT-012',
        severity: 'medium',
        title: 'main() has no always io or limited_to restriction',
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: 'THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees',
        whyItMatters: 'Without an IO limit on main, callees with empty contracts may still perform IO or exit.',
        remediation: 'Attach `always io { ... }` or `limited_to { ... }` on main.',
        symbol: 'main',
      });
    }

    // Identify opaque parameters for RT-008
    const opaqueParams = fn.params
      .filter((p) => OPAQUE_TYPE_RE.test(p.type))
      .map((p) => ({ name: p.name, type: p.type }));

    // Inspect each clause for RT-004, RT-008, RT-009, RT-012
    for (const clause of fn.clauses) {
      const body = stripAnttCommentsAndStrings(clause.body);

      // RT-004: Misleading pattern matches in AnTT clauses
      const upperCtorMatch = body.match(/\b(Some|Ok)\s+([A-Z][A-Z0-9_]{2,})\b/);
      if (upperCtorMatch) {
        push({
          ruleId: 'RT-004',
          severity: 'high',
          title: `Pattern \`${upperCtorMatch[0]}\` binds a fresh variable (matches any ${upperCtorMatch[1]})`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
          whyItMatters: 'In Rattle/AnTT clauses, a constant name inside a pattern binds a brand-new variable instead of comparing against the constant.',
          remediation: `Rewrite using equality, e.g. \`result ≡ ${upperCtorMatch[1]} types.${upperCtorMatch[2]}\`.`,
          symbol: fn.name,
        });
      }

      const enumPathMatch = body.match(/\b(Some|Ok|Err)\s+([A-Z]\w*::[A-Z]\w*)\b/);
      if (enumPathMatch) {
        push({
          ruleId: 'RT-004',
          severity: 'high',
          title: `Variant path \`${enumPathMatch[0]}\` may bind a variable instead of matching`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
          whyItMatters: 'A variant name inside a pattern binds a variable whenever the scrutinized value is a reference, wrapper, cell, or type parameter.',
          remediation: 'Match into a variable and compare with `≡` against the explicit enum value.',
          symbol: fn.name,
        });
      }

      const typedLitMatch = body.match(/\b(Some|Ok|Err)\s+(-?\d+[ui](?:8|16|32|64|128|size)|-\d+|'[^']')\b/);
      if (typedLitMatch) {
        push({
          ruleId: 'RT-004',
          severity: 'high',
          title: `Literal \`${typedLitMatch[0]}\` in pattern matches any ${typedLitMatch[1]}`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
          whyItMatters: 'A literal with a suffix, sign, or quotes inside a pattern binds a variable silently in AnTT.',
          remediation: `Use an explicit equality check against the value instead of \`${typedLitMatch[0]}\`.`,
          symbol: fn.name,
        });
      }

      const unspacedOpMatch = body.match(/\b([a-zA-Z_][\w]*)(∷\[\]|\+\d+)(?=\s|$|[),;}\]])/);
      if (unspacedOpMatch) {
        push({
          ruleId: 'RT-004',
          severity: 'high',
          title: `Unspaced operator \`${unspacedOpMatch[0]}\` parses as a single identifier`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
          whyItMatters: 'In AnTT patterns, operators without surrounding spaces merge into a single variable name that matches any value.',
          remediation: 'Add explicit spaces around operators in patterns and expressions.',
          symbol: fn.name,
        });
      }

      // RT-008: equality on opaque types (Cell, Mutex, Atomic, MaybeUninit, Weak, Waker)
      if (/[≡]|==/.test(body) && opaqueParams.length > 0) {
        const hitParam = opaqueParams.find((p) =>
          new RegExp(`\\b${p.name}\\b`).test(body)
        );
        if (hitParam) {
          push({
            ruleId: 'RT-008',
            severity: 'high',
            title: `Equality on opaque type (${hitParam.name}: ${hitParam.type}) says nothing about contents`,
            line: clause.startLine,
            endLine: clause.endLine,
            excerpt: excerptLine(lines, clause.startLine),
            threatModelRef: 'THREAT_MODEL_DETAILS.md#equality-can-say-less-than-it-does-in-code',
            whyItMatters: 'Clauses see nothing inside Cell, RefCell, Mutex, RwLock, Atomic*, Weak, MaybeUninit, or Waker — two distinct values compare equal.',
            remediation: 'State contracts on concrete snapshots or owned values outside interior-mutability wrappers.',
            symbol: fn.name,
          });
        }
      }

      // RT-008: `.new` in requires can make a precondition empty
      if (clause.kind === 'requires' && /\.new\b/.test(body)) {
        push({
          ruleId: 'RT-008',
          severity: 'high',
          title: 'Reference `.new` inside requires clause can make contract empty',
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: 'THREAT_MODEL_DETAILS.md#contracts-that-mislead',
          whyItMatters: 'Referencing a mutable borrow’s `.new` (value when the borrow ends) inside a precondition can render the contract vacuous.',
          remediation: 'Restrict `.new` references to `ensures` clauses and avoid wrapping `(x).new` tricks.',
          symbol: fn.name,
        });
      }

      // RT-009: bytes_in / bytes_out
      if (/\bbytes_(in|out)\b/.test(body)) {
        push({
          ruleId: 'RT-009',
          severity: 'high',
          title: 'bytes_in / bytes_out misses pwrite64 and reopened descriptors',
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
          whyItMatters: 'A program can bypass bytes_in/bytes_out limits using syscalls like pwrite64 or by reopening a descriptor.',
          remediation: 'Use `Transfers` in IO specifications or explicitly disallow every unlisted syscall.',
          symbol: fn.name,
        });
      }

      // RT-012: conditional total_if / panics_only_if
      if (clause.kind === 'total_if' || clause.kind === 'panics_only_if') {
        push({
          ruleId: 'RT-012',
          severity: 'medium',
          title: `${fn.name}: conditional ${clause.kind} depends on caller/trait bounds`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: 'THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to',
          whyItMatters: `Termination/panic freedom of ${fn.name} is conditional on its generic parameter's ${clause.kind} clause.`,
          remediation: 'Confirm concrete instantiations satisfy total/never-panic bounds where required.',
          symbol: fn.name,
        });
      }
    }
  }
}

export function auditFile(filename: string, source: string): AuditResult {
  const file = parseSource(filename, source);
  const findings: Finding[] = [];
  let seq = 1;

  const push = (entry: Omit<Finding, 'id'>) => {
    findings.push({ id: `F-${seq++}`, ...entry });
  };

  if (file.kind === 'bazel') {
    analyzeBazel(file, push);
  } else if (file.kind === 'antt') {
    analyzeAntt(file, push);
  } else {
    analyzeRattle(file, push);
  }

  // Sort by severity then line number
  const sevOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2 };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || a.line - b.line);

  const contracts = file.functions.map(humanizeFunction);
  const { score, grade } = makeScore(findings);

  const metrics: AuditMetrics = {
    score,
    grade,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    totalFindings: findings.length,
    functionCount: file.functions.length,
    contractClauseCount: file.functions.reduce((acc, f) => acc + f.clauses.length, 0),
    ghostImportCount: file.ghostImports.length,
    unsafeCount: file.unsafeImpls.length + file.unsafeBlocks.length,
    externCount: file.externBlocks.length + file.functions.filter((f) => f.isExtern && !f.inExternBlock).length,
  };

  const generatedAt = new Date().toISOString();
  const baseResult: AuditResult = {
    file,
    findings,
    contracts,
    metrics,
    markdown: '',
    fixPrompt: '',
    generatedAt,
  };

  baseResult.markdown = buildMarkdownReport(baseResult);
  baseResult.fixPrompt = buildAiFixPrompt(baseResult);
  return baseResult;
}

export function auditFiles(entries: Array<{ filename: string; source: string }>): RepoAuditResult {
  const files = entries.map((e) => auditFile(e.filename, e.source));
  const allFindings = files.flatMap((f) => f.findings);
  const { score, grade } = makeScore(allFindings);

  const repoResult: RepoAuditResult = {
    files,
    score,
    grade,
    critical: allFindings.filter((f) => f.severity === 'critical').length,
    high: allFindings.filter((f) => f.severity === 'high').length,
    medium: allFindings.filter((f) => f.severity === 'medium').length,
    totalFindings: allFindings.length,
    markdown: '',
  };

  repoResult.markdown = buildRepoMarkdownReport(repoResult);
  return repoResult;
}
