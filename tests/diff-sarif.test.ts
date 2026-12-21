import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { auditFiles, buildSarifReport, diffParsedFiles } from '../src/core';

const CLI_BIN = resolve(process.cwd(), 'bin/rattle-lens.mjs');

describe('contract regression diff engine', () => {
  it('ignores formatting, AnTT comment, and body-only edits', () => {
    const before = `#[total]
pub fn add(a: u32, b: u32) -> u32
    ensures { result ≡ a + b }
{
    a + b
}
`;
    const after = `#[total]
pub fn add(a: u32, b: u32) -> u32
    ensures { result   ≡   a + b -- old comment added
    }
{
    let x = a;
    x + b
}
`;
    const diff = diffParsedFiles('math.rt', before, after);
    expect(diff.critical).toBe(0);
    expect(diff.high).toBe(0);
    expect(diff.medium).toBe(0);
    expect(diff.items).toHaveLength(0);
  });

  it('catches deleted ensures, dropped #[total], added requires, and added trust bypasses', () => {
    const before = `#[total]
#[never_panics]
pub fn transfer(x: u64) -> u64
    ensures { result ≡ x }
{ x }
`;
    const after = `#[partial]
pub fn transfer(x: u64) -> u64
    requires { x > 10 }
{
    let _v = std::vec::from_elem(0u8, !0);
    x
}
`;
    const diff = diffParsedFiles('bank.rt', before, after);
    expect(diff.items.some((i) => i.severity === 'critical' && i.kind === 'ENSURES_REMOVED')).toBe(true);
    expect(diff.items.some((i) => i.severity === 'critical' && i.kind === 'TRUST_BYPASS_ADDED' && i.ruleId === 'RT-005')).toBe(true);
    expect(diff.items.some((i) => i.severity === 'high' && i.kind === 'GUARANTEE_DROPPED')).toBe(true);
    expect(diff.items.some((i) => i.severity === 'high' && i.kind === 'REQUIRES_ADDED')).toBe(true);
  });

  it('marks reworded clauses as CLAUSE_MODIFIED requiring human check without claiming equivalence', () => {
    const before = `pub fn f(x: u32) -> u32 ensures { result > 0 } { x }\n`;
    const after = `pub fn f(x: u32) -> u32 ensures { result >= 1 } { x }\n`;
    const diff = diffParsedFiles('eq.rt', before, after);
    expect(diff.critical).toBe(0);
    const mod = diff.items.find((i) => i.kind === 'CLAUSE_MODIFIED');
    expect(mod).toBeDefined();
    expect(mod?.severity).toBe('medium');
    expect(mod?.message).toContain('needs human check');
  });

  it('records strengthened contracts as info without failing thresholds', () => {
    const before = `pub fn f(x: u32) -> u32 requires { x > 0 } { x }\n`;
    const after = `#[total]\npub fn f(x: u32) -> u32 ensures { result ≡ x } { x }\n`;
    const diff = diffParsedFiles('better.rt', before, after);
    expect(diff.critical).toBe(0);
    expect(diff.high).toBe(0);
    expect(diff.medium).toBe(0);
    expect(diff.strengthened).toBeGreaterThanOrEqual(3);
  });

  it('catches contract weakening across --diff in a temp git repo including symlinked targets', () => {
    const dir = mkdtempSync(join(tmpdir(), 'rattle-lens-git-diff-'));
    try {
      const targetDir = join(dir, 'shared');
      const linkDir = join(dir, 'example');
      mkdirSync(targetDir, { recursive: true });
      mkdirSync(linkDir, { recursive: true });

      const targetFile = join(targetDir, 'bits.rt');
      const linkFile = join(linkDir, 'bits.rt');
      writeFileSync(
        targetFile,
        `pub fn refill(n: u64) -> u64\n    ensures { result >= 56 }\n{ n }\n`,
        'utf8'
      );
      symlinkSync('../shared/bits.rt', linkFile);

      execFileSync('git', ['init'], { cwd: dir });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
      execFileSync('git', ['add', '.'], { cwd: dir });
      execFileSync('git', ['commit', '-m', 'base'], { cwd: dir });

      writeFileSync(targetFile, `pub fn refill(n: u64) -> u64\n{ n }\n`, 'utf8');
      execFileSync('git', ['add', '.'], { cwd: dir });
      execFileSync('git', ['commit', '-m', 'drop ensures'], { cwd: dir });

      const jsonOut = execFileSync('node', [CLI_BIN, '--diff', 'HEAD~1..HEAD', '--format', 'json'], {
        cwd: dir,
        encoding: 'utf8',
      });
      const parsed = JSON.parse(jsonOut);
      expect(parsed.critical).toBeGreaterThanOrEqual(2);
      const files = parsed.files.map((f: { filename: string }) => f.filename);
      expect(files).toContain('shared/bits.rt');
      expect(files).toContain('example/bits.rt');

      // Also test --diff-files non-git mode and --fail-on exit code 1
      const beforePath = join(dir, 'before.rt');
      const afterPath = join(dir, 'after.rt');
      writeFileSync(beforePath, `pub fn ok(x: u32) -> u32 ensures { result ≡ x } { x }\n`, 'utf8');
      writeFileSync(afterPath, `pub fn ok(x: u32) -> u32 { x }\n`, 'utf8');

      let exitCode = 0;
      try {
        execFileSync('node', [CLI_BIN, '--diff-files', beforePath, afterPath, '--fail-on', 'critical'], {
          encoding: 'utf8',
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch (err: unknown) {
        exitCode = (err as { status?: number }).status ?? 0;
      }
      expect(exitCode).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SARIF 2.1.0 output', () => {
  it('emits valid SARIF 2.1.0 JSON via core and CLI', () => {
    const repo = auditFiles([
      { filename: 'pkg\\bad.rt', source: 'extern "C" { fn boom(); }\npub fn main() -> u8 { 0 }\n' },
    ]);
    const sarif = buildSarifReport(repo, '0.3.0');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-2.1.0');
    expect(sarif.runs[0].tool.driver.rules).toHaveLength(12);
    expect(sarif.runs[0].tool.driver.version).toBe('0.3.0');

    const rt001 = sarif.runs[0].results.find((r) => r.ruleId === 'RT-001');
    expect(rt001?.level).toBe('error');
    expect(rt001?.locations[0].physicalLocation.artifactLocation.uri).toBe('pkg/bad.rt');
    expect(rt001?.locations[0].physicalLocation.region.startLine).toBe(1);

    const rt012 = sarif.runs[0].results.find((r) => r.ruleId === 'RT-012');
    expect(rt012?.level).toBe('warning');

    const dir = mkdtempSync(join(tmpdir(), 'rattle-lens-sarif-'));
    try {
      const f = join(dir, 'sample.rt');
      writeFileSync(f, 'extern "C" { fn boom(); }\n', 'utf8');
      const out = execFileSync('node', [CLI_BIN, f, '--format', 'sarif'], { encoding: 'utf8' });
      const parsed = JSON.parse(out);
      expect(parsed.version).toBe('2.1.0');
      expect(parsed.runs[0].results.length).toBeGreaterThanOrEqual(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
