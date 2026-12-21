export type FileKind = 'rattle' | 'bazel' | 'antt';

export type Severity = 'critical' | 'high' | 'medium';

export type AuditGrade = 'A' | 'B' | 'C' | 'D';

export type RuleId =
  | 'RT-001'
  | 'RT-002'
  | 'RT-003'
  | 'RT-004'
  | 'RT-005'
  | 'RT-006'
  | 'RT-007'
  | 'RT-008'
  | 'RT-009'
  | 'RT-010'
  | 'RT-011'
  | 'RT-012';

export type ClauseKind =
  | 'requires'
  | 'ensures'
  | 'always'
  | 'total_if'
  | 'panics_only_if'
  | 'ensures_panic'
  | 'limited_to';

export interface ContractClause {
  kind: ClauseKind;
  label?: string;
  isIo: boolean;
  isStarred: boolean;
  body: string;
  startLine: number;
  endLine: number;
  raw: string;
}

export interface ParsedParam {
  name: string;
  type: string;
}

export interface ParsedFunction {
  name: string;
  container?: string;
  qualifiedName: string;
  line: number;
  signatureLineEnd: number;
  bodyStartLine?: number;
  bodyEndLine?: number;
  visibility: string;
  isConst: boolean;
  isAsync: boolean;
  isUnsafe: boolean;
  isExtern: boolean;
  isMain: boolean;
  inExternBlock: boolean;
  inTraitDecl: boolean;
  attributes: string[];
  params: ParsedParam[];
  returnType: string;
  clauses: ContractClause[];
  effectiveTotal: boolean;
  effectiveNeverPanics: boolean;
  hasAlwaysIo: boolean;
  hasUnconfined: boolean;
  hasPartial: boolean;
  signatureRaw: string;
  bodyRaw: string;
  genericBounds: string;
}

export interface GhostImport {
  line: number;
  endLine: number;
  raw: string;
  specRef: string;
}

export interface UnsafeImpl {
  line: number;
  traitName: string;
  targetType: string;
  ghostFields: Array<{ name: string; line: number; body: string }>;
  raw: string;
}

export interface UnsafeBlock {
  line: number;
  snippet: string;
}

export interface ParsedFile {
  filename: string;
  kind: FileKind;
  source: string;
  lines: string[];
  crateAttributes: Array<{ name: string; arg?: string; line: number; raw: string }>;
  hasCrateTotal: boolean;
  hasCrateNeverPanics: boolean;
  hasDialectRust: boolean;
  ghostImports: GhostImport[];
  externBlocks: Array<{ startLine: number; endLine: number; abi?: string; raw: string }>;
  unsafeImpls: UnsafeImpl[];
  unsafeBlocks: UnsafeBlock[];
  functions: ParsedFunction[];
}

export interface Finding {
  id: string;
  ruleId: RuleId;
  severity: Severity;
  title: string;
  line: number;
  endLine: number;
  excerpt: string;
  threatModelRef: string;
  whyItMatters: string;
  remediation: string;
  symbol?: string;
}

export interface HumanizedClause {
  clause: ContractClause;
  plainEnglish: string;
  tags: string[];
}

export interface HumanizedFunction {
  name: string;
  line: number;
  signature: string;
  guarantees: string[];
  warnings: string[];
  clauses: HumanizedClause[];
}

export interface AuditMetrics {
  score: number;
  grade: AuditGrade;
  critical: number;
  high: number;
  medium: number;
  totalFindings: number;
  functionCount: number;
  contractClauseCount: number;
  ghostImportCount: number;
  unsafeCount: number;
  externCount: number;
}

export interface AuditResult {
  file: ParsedFile;
  findings: Finding[];
  contracts: HumanizedFunction[];
  metrics: AuditMetrics;
  markdown: string;
  fixPrompt: string;
  generatedAt: string;
}

export interface RepoAuditResult {
  files: AuditResult[];
  score: number;
  grade: AuditGrade;
  critical: number;
  high: number;
  medium: number;
  totalFindings: number;
  markdown: string;
}

export interface PresetSample {
  id: string;
  label: string;
  shortLabel: string;
  filename: string;
  origin: 'upstream' | 'synthetic';
  attribution: string;
  sourceUrl?: string;
  description: string;
  source: string;
}
