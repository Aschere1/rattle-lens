import { auditFile } from './analyzer';
import type { AuditResult, ContractClause, Finding, ParsedFunction } from './types';

export type DiffSeverity = 'critical' | 'high' | 'medium' | 'info';

export type ContractDiffKind =
  | 'TRUST_BYPASS_ADDED'
  | 'ENSURES_REMOVED'
  | 'GUARANTEE_DROPPED'
  | 'REQUIRES_ADDED'
  | 'TRUST_RISK_ADDED'
  | 'CLAUSE_MODIFIED'
  | 'CONTRACT_FN_REMOVED'
  | 'GHOST_SPEC_CHANGED'
  | 'STRENGTHENED';

export interface ContractDiffItem {
  severity: DiffSeverity;
  kind: ContractDiffKind;
  file: string;
  symbol?: string;
  line?: number;
  message: string;
  before?: string;
  after?: string;
  ruleId?: string;
}

export interface FileContractDiff {
  filename: string;
  status: 'added' | 'modified' | 'deleted' | 'unchanged';
  items: ContractDiffItem[];
  critical: number;
  high: number;
  medium: number;
  strengthened: number;
}

export interface RepoContractDiff {
  baseLabel: string;
  headLabel: string;
  files: FileContractDiff[];
  critical: number;
  high: number;
  medium: number;
  strengthened: number;
  totalRegressions: number;
  markdown: string;
  fixPrompt: string;
}

/**
 * Strip AnTT line comments (`-- ...`) outside double-quoted strings, keeping
 * literal string contents intact (unlike comment+string stripping).
 */
function stripAnttCommentsOnly(text: string): string {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < n && text[i] !== '\n') i++;
      out += ' ';
      continue;
    }
    if (ch === '"') {
      out += ch;
      i++;
      while (i < n) {
        if (text[i] === '\\' && i + 1 < n) {
          out += text[i] + text[i + 1];
          i += 2;
          continue;
        }
        out += text[i];
        if (text[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

export function normalizeClauseBody(body: string): string {
  return stripAnttCommentsOnly(body).replace(/\s+/g, ' ').trim();
}

function keyFunctions(functions: ParsedFunction[]): Map<string, ParsedFunction> {
  const seen = new Map<string, number>();
  const out = new Map<string, ParsedFunction>();
  for (const fn of functions) {
    const base = fn.qualifiedName || fn.name;
    const count = (seen.get(base) ?? 0) + 1;
    seen.set(base, count);
    const key = count === 1 ? base : `${base}#${count}`;
    out.set(key, fn);
  }
  return out;
}

function clauseBucketKey(c: ContractClause): string {
  if (c.kind === 'always' && c.isIo) return 'always_io';
  return c.isStarred ? `${c.kind}*` : c.kind;
}

function subtractMultiset<T>(before: T[], after: T[], keyFn: (x: T) => string): {
  removed: T[];
  added: T[];
} {
  const afterCounts = new Map<string, T[]>();
  for (const item of after) {
    const k = keyFn(item);
    const list = afterCounts.get(k);
    if (list) list.push(item);
    else afterCounts.set(k, [item]);
  }

  const removed: T[] = [];
  for (const item of before) {
    const k = keyFn(item);
    const bucket = afterCounts.get(k);
    if (bucket && bucket.length > 0) {
      bucket.pop();
    } else {
      removed.push(item);
    }
  }

  const added: T[] = [];
  for (const list of afterCounts.values()) {
    for (const item of list) added.push(item);
  }
  return { removed, added };
}

function findingFingerprint(f: Finding): string {
  const excerptNorm = f.excerpt.replace(/\s+/g, ' ').trim();
  return `${f.ruleId}|${f.severity}|${f.symbol ?? ''}|${excerptNorm}`;
}

function isCriticalBypassFinding(f: Finding): boolean {
  return f.ruleId === 'RT-001' || f.ruleId === 'RT-002' || f.ruleId === 'RT-005';
}

function isHighRiskFinding(f: Finding): boolean {
  if (
    f.ruleId === 'RT-003' ||
    f.ruleId === 'RT-004' ||
    f.ruleId === 'RT-006' ||
    f.ruleId === 'RT-007' ||
    f.ruleId === 'RT-008' ||
    f.ruleId === 'RT-009' ||
    f.ruleId === 'RT-010'
  ) {
    return true;
  }
  return f.ruleId === 'RT-011' && f.severity === 'high';
}

function isGuaranteeBucket(bucket: string): boolean {
  return (
    bucket === 'ensures' ||
    bucket === 'ensures*' ||
    bucket === 'ensures_panic' ||
    bucket === 'always' ||
    bucket === 'always_io' ||
    bucket === 'limited_to'
  );
}

function isRequiresBucket(bucket: string): boolean {
  return bucket === 'requires' || bucket === 'requires*';
}

function countSeverities(items: ContractDiffItem[]) {
  return {
    critical: items.filter((i) => i.severity === 'critical').length,
    high: items.filter((i) => i.severity === 'high').length,
    medium: items.filter((i) => i.severity === 'medium').length,
    strengthened: items.filter((i) => i.severity === 'info').length,
  };
}

function severityOrder(s: DiffSeverity): number {
  if (s === 'critical') return 0;
  if (s === 'high') return 1;
  if (s === 'medium') return 2;
  return 3;
}

export function diffParsedFiles(
  filename: string,
  beforeSource: string | null,
  afterSource: string | null
): FileContractDiff {
  const beforeAudit: AuditResult | null = beforeSource !== null ? auditFile(filename, beforeSource) : null;
  const afterAudit: AuditResult | null = afterSource !== null ? auditFile(filename, afterSource) : null;

  const status: FileContractDiff['status'] =
    beforeSource === null && afterSource !== null
      ? 'added'
      : beforeSource !== null && afterSource === null
        ? 'deleted'
        : beforeSource === afterSource
          ? 'unchanged'
          : 'modified';

  const items: ContractDiffItem[] = [];

  if (status === 'unchanged') {
    return { filename, status, items, critical: 0, high: 0, medium: 0, strengthened: 0 };
  }

  // 1. Net new trust-bypass / high-risk findings introduced in `after`
  if (afterAudit) {
    const beforeFindings = beforeAudit ? beforeAudit.findings : [];
    const { added: newFindings } = subtractMultiset(
      beforeFindings,
      afterAudit.findings,
      findingFingerprint
    );

    for (const f of newFindings) {
      if (isCriticalBypassFinding(f)) {
        items.push({
          severity: 'critical',
          kind: 'TRUST_BYPASS_ADDED',
          file: filename,
          symbol: f.symbol,
          line: f.line,
          ruleId: f.ruleId,
          message: `New trust bypass (${f.ruleId}): ${f.title}`,
          after: f.excerpt,
        });
      } else if (isHighRiskFinding(f)) {
        items.push({
          severity: 'high',
          kind: 'TRUST_RISK_ADDED',
          file: filename,
          symbol: f.symbol,
          line: f.line,
          ruleId: f.ruleId,
          message: `New trust risk (${f.ruleId}): ${f.title}`,
          after: f.excerpt,
        });
      }
    }
  }

  // 2. Ghost imports diff
  const beforeGhosts = beforeAudit ? beforeAudit.file.ghostImports : [];
  const afterGhosts = afterAudit ? afterAudit.file.ghostImports : [];
  const ghostDiff = subtractMultiset(beforeGhosts, afterGhosts, (g) =>
    normalizeClauseBody(g.specRef)
  );
  if (ghostDiff.added.length > 0 || (beforeGhosts.length > 0 && ghostDiff.removed.length > 0)) {
    for (const g of ghostDiff.added) {
      items.push({
        severity: 'medium',
        kind: 'GHOST_SPEC_CHANGED',
        file: filename,
        line: g.line,
        message: 'New or modified ghost spec import requires review',
        after: g.specRef,
      });
    }
  }

  // 3. Function-level contract & guarantee diff
  const beforeFns = keyFunctions(beforeAudit ? beforeAudit.file.functions : []);
  const afterFns = keyFunctions(afterAudit ? afterAudit.file.functions : []);

  for (const [fnKey, bFn] of beforeFns.entries()) {
    const aFn = afterFns.get(fnKey);
    if (!aFn) {
      const hasContractSurface =
        bFn.clauses.length > 0 || bFn.effectiveTotal || bFn.effectiveNeverPanics;
      if (bFn.visibility.startsWith('pub') && hasContractSurface) {
        items.push({
          severity: 'medium',
          kind: 'CONTRACT_FN_REMOVED',
          file: filename,
          symbol: fnKey,
          line: bFn.line,
          message: `Public contracted function \`${fnKey}\` was removed or renamed`,
          before: bFn.signatureRaw,
        });
      }
      continue;
    }

    // Guarantee attributes diff
    if (bFn.effectiveTotal && !aFn.effectiveTotal) {
      items.push({
        severity: 'high',
        kind: 'GUARANTEE_DROPPED',
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` lost effective #[total] guarantee`,
        before: '#[total]',
        after: aFn.hasPartial ? '#[partial]' : '(removed)',
      });
    } else if (!bFn.effectiveTotal && aFn.effectiveTotal) {
      items.push({
        severity: 'info',
        kind: 'STRENGTHENED',
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` gained effective #[total] guarantee`,
        after: '#[total]',
      });
    }

    if (bFn.effectiveNeverPanics && !aFn.effectiveNeverPanics) {
      items.push({
        severity: 'high',
        kind: 'GUARANTEE_DROPPED',
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` lost effective #[never_panics] guarantee`,
        before: '#[never_panics]',
        after: aFn.hasPartial ? '#[partial]' : '(removed)',
      });
    } else if (!bFn.effectiveNeverPanics && aFn.effectiveNeverPanics) {
      items.push({
        severity: 'info',
        kind: 'STRENGTHENED',
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` gained effective #[never_panics] guarantee`,
        after: '#[never_panics]',
      });
    }

    if (!bFn.hasPartial && aFn.hasPartial) {
      items.push({
        severity: 'high',
        kind: 'GUARANTEE_DROPPED',
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` added #[partial] (drops totality / panic-freedom)`,
        after: '#[partial]',
      });
    }

    if (!bFn.hasUnconfined && aFn.hasUnconfined) {
      items.push({
        severity: 'high',
        kind: 'GUARANTEE_DROPPED',
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` added #[unconfined] (relaxes exit bounds)`,
        after: '#[unconfined]',
      });
    }

    // Clause-by-clause multiset diff grouped by bucket
    const buckets = new Set<string>([
      ...bFn.clauses.map(clauseBucketKey),
      ...aFn.clauses.map(clauseBucketKey),
    ]);

    for (const bucket of buckets) {
      const bList = bFn.clauses.filter((c) => clauseBucketKey(c) === bucket);
      const aList = aFn.clauses.filter((c) => clauseBucketKey(c) === bucket);
      const { removed, added } = subtractMultiset(bList, aList, (c) => normalizeClauseBody(c.body));

      const pairedCount = Math.min(removed.length, added.length);
      for (let i = 0; i < pairedCount; i++) {
        items.push({
          severity: 'medium',
          kind: 'CLAUSE_MODIFIED',
          file: filename,
          symbol: fnKey,
          line: added[i].startLine,
          message: `\`${fnKey}\` ${bucket} clause changed — needs human check (heuristic diff cannot prove equivalence)`,
          before: normalizeClauseBody(removed[i].body),
          after: normalizeClauseBody(added[i].body),
        });
      }

      if (removed.length > pairedCount) {
        for (let i = pairedCount; i < removed.length; i++) {
          const c = removed[i];
          if (isGuaranteeBucket(bucket)) {
            items.push({
              severity: 'critical',
              kind: 'ENSURES_REMOVED',
              file: filename,
              symbol: fnKey,
              line: aFn.line,
              message: `\`${fnKey}\` removed ${bucket} clause`,
              before: normalizeClauseBody(c.body),
            });
          } else if (isRequiresBucket(bucket)) {
            items.push({
              severity: 'info',
              kind: 'STRENGTHENED',
              file: filename,
              symbol: fnKey,
              line: aFn.line,
              message: `\`${fnKey}\` dropped ${bucket} precondition`,
              before: normalizeClauseBody(c.body),
            });
          } else {
            items.push({
              severity: 'medium',
              kind: 'CLAUSE_MODIFIED',
              file: filename,
              symbol: fnKey,
              line: aFn.line,
              message: `\`${fnKey}\` removed conditional ${bucket} clause — needs human check`,
              before: normalizeClauseBody(c.body),
            });
          }
        }
      }

      if (added.length > pairedCount) {
        for (let i = pairedCount; i < added.length; i++) {
          const c = added[i];
          if (isRequiresBucket(bucket)) {
            items.push({
              severity: 'high',
              kind: 'REQUIRES_ADDED',
              file: filename,
              symbol: fnKey,
              line: c.startLine,
              message: `\`${fnKey}\` added stricter ${bucket} precondition`,
              after: normalizeClauseBody(c.body),
            });
          } else if (isGuaranteeBucket(bucket)) {
            items.push({
              severity: 'info',
              kind: 'STRENGTHENED',
              file: filename,
              symbol: fnKey,
              line: c.startLine,
              message: `\`${fnKey}\` added ${bucket} guarantee`,
              after: normalizeClauseBody(c.body),
            });
          } else {
            items.push({
              severity: 'medium',
              kind: 'CLAUSE_MODIFIED',
              file: filename,
              symbol: fnKey,
              line: c.startLine,
              message: `\`${fnKey}\` added conditional ${bucket} clause — needs human check`,
              after: normalizeClauseBody(c.body),
            });
          }
        }
      }
    }
  }

  items.sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity) || (a.line ?? 0) - (b.line ?? 0));
  const counts = countSeverities(items);

  return {
    filename,
    status,
    items,
    ...counts,
  };
}

export function buildDiffMarkdownReport(diff: RepoContractDiff): string {
  const lines: string[] = [
    `## rattle-lens Contract Diff (\`${diff.baseLabel}\` → \`${diff.headLabel}\`)`,
    '',
    `**Files Compared:** ${diff.files.length} · **Critical:** ${diff.critical} · **High:** ${diff.high} · **Medium:** ${diff.medium} · **Strengthened:** ${diff.strengthened}`,
    '',
    '> Heuristic diff checks contract text, guarantees, and threat-model findings — modified clauses always require human review because static comparison cannot prove semantic equivalence.',
    '',
  ];

  const allItems = diff.files.flatMap((f) => f.items);
  if (allItems.length === 0) {
    lines.push('No contract regressions or clause changes detected.');
    return lines.join('\n');
  }

  lines.push('| Severity | Kind | File | Line | Summary |');
  lines.push('| :--- | :--- | :--- | :--- | :--- |');
  for (const item of allItems) {
    const safeMsg = item.message.replace(/\|/g, '\\|');
    const lineRef = item.line ? `L${item.line}` : '—';
    lines.push(
      `| **${item.severity.toUpperCase()}** | \`${item.kind}\` | \`${item.file}\` | \`${lineRef}\` | ${safeMsg} |`
    );
  }
  return lines.join('\n');
}

export function buildDiffFixPrompt(diff: RepoContractDiff): string {
  const regressions = diff.files
    .flatMap((f) => f.items)
    .filter((item) => item.severity !== 'info');

  if (regressions.length === 0) {
    return [
      `rattle-lens contract diff (${diff.baseLabel} -> ${diff.headLabel}) found 0 regressions across ${diff.files.length} file(s).`,
      '',
      'Still verify with a real Rattle verdict build and inspect `NAME.verdict.axioms` before merging.',
    ].join('\n');
  }

  const lines: string[] = [
    `Review and fix the Rattle contract regressions between \`${diff.baseLabel}\` and \`${diff.headLabel}\` flagged by \`rattle-lens\` v0.3.0.`,
    '',
    `Summary — Critical: ${diff.critical}, High: ${diff.high}, Medium: ${diff.medium}, Strengthened: ${diff.strengthened}.`,
    '',
    '### Hard Anti-Cheat Constraints (must obey)',
    '- Do NOT restore a green check by deleting `ensures`, dropping `#[total]`/`#[never_panics]`, or adding `#[partial]`/`#[unconfined]`.',
    '- Do NOT introduce `proved = False`, `unproved`, `rattle_join`, `extern` axioms, or `from_elem(..., !0)` / `out_of_memory()`.',
    '- For every `CLAUSE_MODIFIED` item, explicitly justify whether the new clause preserves or strengthens the original promise.',
    '',
    '### Contract Changes to Address',
  ];

  regressions.forEach((item, idx) => {
    const loc = item.line ? `${item.file}:L${item.line}` : item.file;
    lines.push(`${idx + 1}. **[${item.severity.toUpperCase()}] ${item.kind} (\`${loc}\`)** — ${item.message}`);
    if (item.before) lines.push(`   - Before: \`${item.before}\``);
    if (item.after) lines.push(`   - After: \`${item.after}\``);
  });

  return lines.join('\n');
}

export function diffRepoFiles(
  pairs: Array<{ filename: string; beforeSource: string | null; afterSource: string | null }>,
  baseLabel = 'before',
  headLabel = 'after'
): RepoContractDiff {
  const files = pairs.map((p) => diffParsedFiles(p.filename, p.beforeSource, p.afterSource));
  const critical = files.reduce((acc, f) => acc + f.critical, 0);
  const high = files.reduce((acc, f) => acc + f.high, 0);
  const medium = files.reduce((acc, f) => acc + f.medium, 0);
  const strengthened = files.reduce((acc, f) => acc + f.strengthened, 0);

  const base: RepoContractDiff = {
    baseLabel,
    headLabel,
    files,
    critical,
    high,
    medium,
    strengthened,
    totalRegressions: critical + high + medium,
    markdown: '',
    fixPrompt: '',
  };
  base.markdown = buildDiffMarkdownReport(base);
  base.fixPrompt = buildDiffFixPrompt(base);
  return base;
}
