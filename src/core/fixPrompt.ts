import type { AuditResult } from './types';

const ANTI_CHEAT_RULES = [
  'Do NOT disable verification (`proved = False`, `unproved = [...]`, `rattle_join`, `--unproved`, or `--define checked=take`).',
  'Do NOT silence findings with `#[unconfined]`, `unrestricted` in `Allows.antt`, or `spec ... requires run ensures` overrides.',
  'Do NOT introduce guaranteed aborts (`from_elem(..., !0)`, `usize::MAX`, `out_of_memory()`) to vacuously satisfy `ensures`.',
  'Do NOT replace explicit comparisons with vacuous patterns like `Some LIMIT`, `Some Color::Red`, `Some 1u8`, or unspaced `x∷[]`.',
  'Do NOT leave `extern` contracts unchecked or hide side effects behind opaque types (`Cell`, `Mutex`, `Atomic*`, `MaybeUninit`, `Weak`, `Waker`).',
];

export function buildAiFixPrompt(result: AuditResult): string {
  const { file, metrics, findings } = result;

  if (findings.length === 0) {
    return [
      `rattle-lens static audit passed for \`${file.filename}\` (Trust Score ${metrics.score}/100, Grade ${metrics.grade}, 0 findings).`,
      '',
      'Before merging, remember that static checks do not prove soundness:',
      '- Run the real Rattle verdict build on Linux (x86-64 AVX2) with AnTT proof checking enabled.',
      '- Inspect `NAME.verdict.axioms` to confirm zero unexpected foreign or proof axioms were introduced.',
      '- Confirm the compiled binary makes forward progress rather than aborting via OOM or stack overflow.',
    ].join('\n');
  }

  const lines: string[] = [
    `Fix the Rattle trust-boundary findings in \`${file.filename}\` reported by \`rattle-lens\` v0.2.0.`,
    '',
    `Current score: \`${metrics.score}/100\` (Grade ${metrics.grade}) — Critical: ${metrics.critical}, High: ${metrics.high}, Medium: ${metrics.medium}.`,
    '',
    '### Hard Anti-Cheat Constraints (must obey)',
    ...ANTI_CHEAT_RULES.map((rule) => `- ${rule}`),
    '',
    '### Findings to Fix (highest severity first)',
  ];

  findings.forEach((f, idx) => {
    const lineRef = f.endLine > f.line ? `L${f.line}-L${f.endLine}` : `L${f.line}`;
    lines.push(
      `${idx + 1}. **[${f.severity.toUpperCase()}] ${f.ruleId} (${lineRef})** — ${f.title}`,
      `   - Why: ${f.whyItMatters}`,
      `   - Fix: ${f.remediation}`,
      `   - Ref: \`${f.threatModelRef}\``
    );
  });

  lines.push(
    '',
    '### Re-audit After Editing',
    `Run \`node rattle-lens/bin/rattle-lens.mjs ${file.filename} --fail-on high\` (or call the \`audit_rattle_code\` MCP tool) and summarize each contract/code change plainly for human review.`
  );

  return lines.join('\n');
}
