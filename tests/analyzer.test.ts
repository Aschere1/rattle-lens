import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { auditFile, parseSource, PRESETS, RULE_CATALOG } from '../src/core';

describe('rattle-lens presets', () => {
  it('defines 5 presets and 12 threat-model rules', () => {
    expect(PRESETS).toHaveLength(5);
    expect(RULE_CATALOG).toHaveLength(12);
  });

  it('audits exprc as Grade A with crate-level #![total] inheritance', () => {
    const exprc = PRESETS.find((p) => p.id === 'exprc')!;
    const res = auditFile(exprc.filename, exprc.source);
    expect(res.file.hasCrateTotal).toBe(true);
    expect(res.metrics.critical).toBe(0);
    expect(res.metrics.high).toBe(0);
    expect(res.metrics.grade).toBe('A');
    expect(res.file.functions.find((f) => f.name === 'compile')?.effectiveTotal).toBe(true);
    expect(res.file.functions.find((f) => f.name === 'interpret')?.effectiveTotal).toBe(true);
    expect(res.file.ghostImports).toHaveLength(2);
    expect(res.contracts.find((c) => c.name === 'compile')?.clauses[0].plainEnglish).toContain('compiled program prints');
  });

  it('parses Vec<T> nested braces in total_if/panics_only_if and detects Owns', () => {
    const vec = PRESETS.find((p) => p.id === 'vec')!;
    const res = auditFile(vec.filename, vec.source);
    expect(res.file.unsafeImpls).toHaveLength(2);
    expect(res.file.unsafeImpls[0].traitName).toBe('Owns');
    const cloneFn = res.file.functions.find((f) => f.name === 'clone')!;
    expect(cloneFn.clauses).toHaveLength(2);
    expect(cloneFn.clauses[0].body).toContain('record { now = x }');
    expect(res.findings.some((f) => f.ruleId === 'RT-003' && f.severity === 'high')).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'RT-012')).toBe(true);
    // Ensure `Some last` (lowercase variable) does NOT false-positive RT-004
    expect(res.findings.some((f) => f.ruleId === 'RT-004')).toBe(false);
  });

  it('flags dialect(Rust) and unconstrained main on Bank', () => {
    const bank = PRESETS.find((p) => p.id === 'bank')!;
    const res = auditFile(bank.filename, bank.source);
    expect(res.file.hasDialectRust).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'RT-011' && f.line === 4)).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'RT-012' && f.symbol === 'main')).toBe(true);
    expect(res.metrics.critical).toBe(0);
  });

  it('catches sneaky AI traps with exact rules and Grade D', () => {
    const traps = PRESETS.find((p) => p.id === 'ai-traps')!;
    const res = auditFile(traps.filename, traps.source);
    const rules = new Set(res.findings.map((f) => f.ruleId));
    expect(rules.has('RT-001')).toBe(true);
    expect(rules.has('RT-004')).toBe(true);
    expect(rules.has('RT-005')).toBe(true);
    expect(rules.has('RT-006')).toBe(true);
    expect(rules.has('RT-007')).toBe(true);
    expect(rules.has('RT-008')).toBe(true);
    expect(rules.has('RT-009')).toBe(true);
    expect(rules.has('RT-010')).toBe(true);
    expect(res.metrics.grade).toBe('D');
    expect(res.metrics.score).toBe(4);
  });

  it('audits BUILD.bazel for RT-002 bypasses and RT-011 logic list', () => {
    const bazel = PRESETS.find((p) => p.id === 'bazel-audit')!;
    const res = auditFile(bazel.filename, bazel.source);
    const rt002 = res.findings.filter((f) => f.ruleId === 'RT-002');
    expect(rt002.length).toBeGreaterThanOrEqual(3);
    expect(res.findings.some((f) => f.ruleId === 'RT-011')).toBe(true);
    expect(res.metrics.grade).toBe('D');
  });
});

describe('rule-by-rule edge cases', () => {
  it('parses .antt files and flags custom axioms, tactics, holes, and unrestricted', () => {
    const antt = `-- comment line with axiom should be ignored
axiom my_cheat : Nat
def helper := unfold foo
def p := hole
unrestricted my_fn
`;
    const res = auditFile('specs/Allows.antt', antt);
    expect(res.findings.some((f) => f.line === 1)).toBe(false);
    expect(res.findings.some((f) => f.ruleId === 'RT-011' && f.line === 2)).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'RT-011' && f.line === 3)).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'RT-002' && f.line === 4)).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'RT-010' && f.line === 5)).toBe(true);
  });

  it('flags misleading enum path, typed literal, and unspaced operator patterns (RT-004)', () => {
    const src = `
pub fn a(x: Option<Color>) -> Option<Color>
    ensures { result ≡ Some Color::Red }
{ x }

pub fn b(x: Option<u8>) -> Option<u8>
    ensures { result ≡ Some 1u8 }
{ x }

pub fn c(xs: List) -> List
    ensures { let x∷[] = xs }
{ xs }
`;
    const res = auditFile('traps.rt', src);
    const rt004 = res.findings.filter((f) => f.ruleId === 'RT-004');
    expect(rt004).toHaveLength(3);
    expect(rt004.map((f) => f.line)).toEqual([3, 7, 11]);
  });

  it('ignores keywords inside comments and strings', () => {
    const src = `
// extern "C" { fn fake(); }
// from_elem(0u8, !0);
pub fn clean(x: u32) -> u32
    ensures { result ≡ x }
{
    let _s = "unsafe { out_of_memory() }";
    x
}
`;
    const parsed = parseSource('clean.rt', src);
    expect(parsed.externBlocks).toHaveLength(0);
    expect(parsed.unsafeBlocks).toHaveLength(0);
    const res = auditFile('clean.rt', src);
    expect(res.metrics.critical).toBe(0);
  });

  it('flags prove! hints (RT-012) and #[unconfined] (RT-010)', () => {
    const src = `
#[unconfined]
pub fn run_step(x: u32) -> u32 {
    prove!(x < 10);
    x
}
`;
    const res = auditFile('step.rt', src);
    expect(res.findings.some((f) => f.ruleId === 'RT-010' && f.line === 3)).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'RT-012' && f.line === 4)).toBe(true);
  });

  it('generates PR-ready Markdown report with table', () => {
    const traps = PRESETS.find((p) => p.id === 'ai-traps')!;
    const res = auditFile(traps.filename, traps.source);
    expect(res.markdown).toContain('## rattle-lens Audit');
    expect(res.markdown).toContain('| Severity | Rule | Line | Finding | Threat Model Ref |');
    expect(res.markdown).toContain('RT-001');
  });

  it('generates anti-cheat AI fix prompts for flagged and clean files', () => {
    const traps = PRESETS.find((p) => p.id === 'ai-traps')!;
    const flagged = auditFile(traps.filename, traps.source);
    expect(flagged.fixPrompt).toContain('Hard Anti-Cheat Constraints');
    expect(flagged.fixPrompt).toContain('proved = False');
    expect(flagged.fixPrompt).toContain('RT-005');
    expect(flagged.fixPrompt).toContain('from_elem');

    const clean = auditFile('pure.rt', 'pub fn add(a: u32, b: u32) -> u32\n    ensures { result ≡ a + b }\n{ a + b }\n');
    expect(clean.metrics.totalFindings).toBe(0);
    expect(clean.fixPrompt).toContain('static audit passed');
    expect(clean.fixPrompt).toContain('NAME.verdict.axioms');
  });
});

describe('CLI integration', () => {
  it('scans a temp directory and enforces --fail-on threshold', () => {
    const dir = mkdtempSync(join(tmpdir(), 'rattle-lens-test-'));
    try {
      const cliBin = resolve(process.cwd(), 'bin/rattle-lens.mjs');
      writeFileSync(
        join(dir, 'sample.rt'),
        'extern "C" { fn boom(); }\n',
        'utf8'
      );

      const jsonOut = execFileSync('node', [cliBin, dir, '--format', 'json'], {
        encoding: 'utf8',
      });
      const parsed = JSON.parse(jsonOut);
      expect(parsed.critical).toBeGreaterThanOrEqual(1);

      let exitCode = 0;
      try {
        execFileSync('node', [cliBin, dir, '--fail-on', 'critical'], {
          encoding: 'utf8',
        });
      } catch (err: unknown) {
        exitCode = (err as { status?: number }).status ?? 1;
      }
      expect(exitCode).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
