import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, readlinkSync, statSync } from 'node:fs';
import { basename, dirname, posix, resolve } from 'node:path';
import { auditFile, auditFiles } from './core/analyzer';
import { diffRepoFiles } from './core/diff';
import { buildSarifReport } from './core/sarif';
import type { Severity } from './core/types';
import { collectFiles, isTargetFile } from './fs-scan';
import { startMcpServer } from './mcp';

const VERSION = '0.3.0';

function printHelp(): void {
  console.log(`rattle-lens v${VERSION}
Static contract visualizer, MCP server & threat-model auditor for Anthropic's Rattle language.

Usage:
  rattle-lens <file-or-dir> [options]
  rattle-lens --diff <git-ref|base..head> [options]
  rattle-lens --diff-files <before> <after> [options]
  rattle-lens --mcp
  rattle-lens --hook [--fail-on critical|high|medium]

Options:
  --format <text|json|markdown|prompt|sarif>
                                  Output format (default: text; sarif is for full audits)
  --fail-on <critical|high|medium|none>
                                  Exit with code 1 if findings meet threshold (default: none; high in --hook)
  --diff <ref|base..head>         Compare changed Rattle/Bazel/AnTT contracts against a git ref or range
  --diff-files <before> <after>   Compare two local files for contract regressions
  --mcp                           Run stdio MCP server (JSON-RPC 2.0, zero dependencies)
  --hook                          Run Claude Code PostToolUse hook reading JSON from stdin (exits 2 on block)
  --help, -h                      Show this help message
  --version, -v                   Show version

Note: Static analysis based on anthropics/rattle THREAT_MODEL docs, not an AnTT proof check.`);
}

type Format = 'text' | 'json' | 'markdown' | 'prompt' | 'sarif';
type FailOn = Severity | 'none';

interface CliOptions {
  target?: string;
  diffRef?: string;
  diffFiles?: [string, string];
  format: Format;
  failOn?: FailOn;
  mcp: boolean;
  hook: boolean;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): CliOptions {
  let target: string | undefined;
  let diffRef: string | undefined;
  let diffFiles: [string, string] | undefined;
  let format: Format = 'text';
  let failOn: FailOn | undefined;
  let mcp = false;
  let hook = false;
  let help = false;
  let version = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--version' || arg === '-v') {
      version = true;
    } else if (arg === '--mcp') {
      mcp = true;
    } else if (arg === '--hook') {
      hook = true;
    } else if (arg === '--diff') {
      const val = argv[++i];
      if (!val || val.startsWith('-')) {
        throw new Error('Expected a git ref or range after --diff (e.g. main or HEAD~1..HEAD).');
      }
      diffRef = val;
    } else if (arg === '--diff-files') {
      const before = argv[++i];
      const after = argv[++i];
      if (!before || !after) {
        throw new Error('Expected two file paths after --diff-files <before> <after>.');
      }
      diffFiles = [before, after];
    } else if (arg === '--format') {
      const val = argv[++i];
      if (val !== 'text' && val !== 'json' && val !== 'markdown' && val !== 'prompt' && val !== 'sarif') {
        throw new Error(`Invalid --format value "${val}". Expected text, json, markdown, prompt, or sarif.`);
      }
      format = val;
    } else if (arg === '--fail-on') {
      const val = argv[++i];
      if (val !== 'critical' && val !== 'high' && val !== 'medium' && val !== 'none') {
        throw new Error(`Invalid --fail-on value "${val}". Expected critical, high, medium, or none.`);
      }
      failOn = val;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag "${arg}". Run with --help for usage.`);
    } else if (!target) {
      target = arg;
    } else {
      throw new Error(`Unexpected extra argument "${arg}". Pass one file or directory.`);
    }
  }

  return { target, diffRef, diffFiles, format, failOn, mcp, hook, help, version };
}

function shouldFail(failOn: FailOn, counts: { critical: number; high: number; medium: number }): boolean {
  if (failOn === 'none') return false;
  if (failOn === 'critical') return counts.critical > 0;
  if (failOn === 'high') return counts.critical > 0 || counts.high > 0;
  return counts.critical > 0 || counts.high > 0 || counts.medium > 0;
}

function extractHookFilePath(payload: unknown): string | null {
  if (!payload || typeof payload !== 'object') return null;
  const obj = payload as Record<string, unknown>;
  const toolInput = obj.tool_input;
  if (toolInput && typeof toolInput === 'object') {
    const ti = toolInput as Record<string, unknown>;
    if (typeof ti.file_path === 'string' && ti.file_path.trim()) return ti.file_path.trim();
    if (typeof ti.path === 'string' && ti.path.trim()) return ti.path.trim();
  }
  if (typeof obj.file_path === 'string' && obj.file_path.trim()) return obj.file_path.trim();
  return null;
}

function runHook(failOn: FailOn): void {
  let raw = '';
  try {
    raw = readFileSync(0, 'utf8').trim();
  } catch {
    process.exitCode = 0;
    return;
  }
  if (!raw) {
    process.exitCode = 0;
    return;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    process.exitCode = 0;
    return;
  }

  const filePath = extractHookFilePath(parsed);
  if (!filePath || !isTargetFile(basename(filePath))) {
    process.exitCode = 0;
    return;
  }

  const absPath = resolve(process.cwd(), filePath);
  if (!existsSync(absPath)) {
    process.exitCode = 0;
    return;
  }

  let st;
  try {
    st = statSync(absPath);
  } catch {
    process.exitCode = 0;
    return;
  }
  if (!st.isFile()) {
    process.exitCode = 0;
    return;
  }

  const source = readFileSync(absPath, 'utf8');
  const result = auditFile(filePath, source);
  if (!shouldFail(failOn, result.metrics)) {
    process.exitCode = 0;
    return;
  }

  process.stderr.write(
    `[rattle-lens hook blocked] ${filePath} failed "${failOn}" threshold (Score ${result.metrics.score}/100, Grade ${result.metrics.grade}).\n\n${result.fixPrompt}\n`
  );
  process.exitCode = 2;
}

function gitShowFile(repoRoot: string, ref: string, relPath: string): string | null {
  try {
    return execFileSync('git', ['show', `${ref}:${relPath}`], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 16 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function readWorkingFile(repoRoot: string, relPath: string): string | null {
  const full = resolve(repoRoot, relPath);
  if (!existsSync(full)) return null;
  try {
    const st = lstatSync(full);
    if (st.isSymbolicLink()) {
      const targetRel = readlinkSync(full);
      const targetAbs = resolve(dirname(full), targetRel);
      if (existsSync(targetAbs) && statSync(targetAbs).isFile()) {
        return readFileSync(targetAbs, 'utf8');
      }
      return null;
    }
    return st.isFile() ? readFileSync(full, 'utf8') : null;
  } catch {
    return null;
  }
}

function collectGitDiffPairs(diffRef: string): {
  baseLabel: string;
  headLabel: string;
  pairs: Array<{ filename: string; beforeSource: string | null; afterSource: string | null }>;
} {
  const repoRoot = execFileSync('git', ['rev-parse', '--show-toplevel'], {
    encoding: 'utf8',
  }).trim();

  const rangeMatch = diffRef.match(/^([^.]+)\.\.(.+)$/);
  const baseRef = rangeMatch ? rangeMatch[1] : diffRef;
  const headRef = rangeMatch ? rangeMatch[2] : null;

  const diffArgs = headRef
    ? ['diff', '--name-status', '-z', baseRef, headRef]
    : ['diff', '--name-status', '-z', baseRef];
  const rawDiff = execFileSync('git', diffArgs, {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });

  const tokens = rawDiff.split('\0').filter((t) => t.length > 0);
  const changedPaths = new Set<string>();
  const pathMeta = new Map<string, { beforePath: string | null; afterPath: string | null }>();

  let i = 0;
  while (i < tokens.length) {
    const status = tokens[i++];
    const code = status[0];
    if (code === 'R' || code === 'C') {
      const oldPath = tokens[i++];
      const newPath = tokens[i++];
      if (newPath) {
        changedPaths.add(newPath);
        pathMeta.set(newPath, { beforePath: code === 'R' ? oldPath : null, afterPath: newPath });
      }
    } else {
      const p = tokens[i++];
      if (p) {
        changedPaths.add(p);
        pathMeta.set(p, {
          beforePath: code === 'A' ? null : p,
          afterPath: code === 'D' ? null : p,
        });
      }
    }
  }

  // Detect tracked Rattle/Bazel/AnTT symlinks whose targets were modified
  const symlinksRaw = execFileSync('git', ['ls-files', '-s', '-z'], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  for (const entry of symlinksRaw.split('\0')) {
    if (!entry.startsWith('120000 ')) continue;
    const tab = entry.indexOf('\t');
    if (tab === -1) continue;
    const linkPath = entry.slice(tab + 1);
    if (!isTargetFile(basename(linkPath))) continue;
    if (changedPaths.has(linkPath)) continue;

    const targetRaw = headRef
      ? gitShowFile(repoRoot, headRef, linkPath)?.trim() ?? null
      : (() => {
          try {
            const full = resolve(repoRoot, linkPath);
            return lstatSync(full).isSymbolicLink() ? readlinkSync(full).trim() : null;
          } catch {
            return null;
          }
        })();
    if (!targetRaw) continue;
    const resolvedTarget = posix.normalize(posix.join(posix.dirname(linkPath), targetRaw));
    if (changedPaths.has(resolvedTarget)) {
      changedPaths.add(linkPath);
      pathMeta.set(linkPath, { beforePath: resolvedTarget, afterPath: resolvedTarget });
    }
  }

  const pairs: Array<{ filename: string; beforeSource: string | null; afterSource: string | null }> = [];
  for (const relPath of [...changedPaths].sort()) {
    if (!isTargetFile(basename(relPath))) continue;
    const meta = pathMeta.get(relPath)!;
    const beforeSource = meta.beforePath ? gitShowFile(repoRoot, baseRef, meta.beforePath) : null;
    const afterSource = meta.afterPath
      ? headRef
        ? gitShowFile(repoRoot, headRef, meta.afterPath)
        : readWorkingFile(repoRoot, meta.afterPath)
      : null;
    pairs.push({ filename: relPath, beforeSource, afterSource });
  }

  return {
    baseLabel: baseRef,
    headLabel: headRef ?? 'working tree',
    pairs,
  };
}

function outputDiff(
  diff: ReturnType<typeof diffRepoFiles>,
  format: Format,
  failOn: FailOn
): void {
  if (format === 'sarif') {
    throw new Error('--format sarif is only supported for full audits, not --diff/--diff-files.');
  }
  if (format === 'json') {
    console.log(JSON.stringify(diff, null, 2));
  } else if (format === 'markdown') {
    console.log(diff.markdown);
  } else if (format === 'prompt') {
    console.log(diff.fixPrompt);
  } else {
    console.log(
      `rattle-lens v${VERSION} diff (${diff.baseLabel} -> ${diff.headLabel}) — ${diff.files.length} file(s) | Critical: ${diff.critical}, High: ${diff.high}, Medium: ${diff.medium}, Strengthened: ${diff.strengthened}`
    );
    for (const f of diff.files) {
      if (f.items.length === 0) {
        console.log(`\n${f.filename} (${f.status}) — no contract changes`);
        continue;
      }
      console.log(`\n${f.filename} (${f.status})`);
      for (const item of f.items) {
        const loc = item.line ? ` L${item.line}` : '';
        console.log(`  [${item.severity.toUpperCase()}] ${item.kind}${loc}: ${item.message}`);
      }
    }
    console.log(
      '\nNote: Heuristic diff checks contract text/guarantees/findings; semantic equivalence requires human review and Rattle verdict.'
    );
  }
  if (shouldFail(failOn, diff)) {
    process.exitCode = 1;
  }
}

function main(): void {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
      printHelp();
      return;
    }
    if (opts.version) {
      console.log(VERSION);
      return;
    }
    if (opts.mcp) {
      startMcpServer();
      return;
    }
    if (opts.hook) {
      runHook(opts.failOn ?? 'high');
      return;
    }
    if (opts.diffFiles) {
      const [beforePath, afterPath] = opts.diffFiles;
      const beforeSource = readFileSync(resolve(process.cwd(), beforePath), 'utf8');
      const afterSource = readFileSync(resolve(process.cwd(), afterPath), 'utf8');
      const diff = diffRepoFiles(
        [{ filename: basename(afterPath), beforeSource, afterSource }],
        beforePath,
        afterPath
      );
      outputDiff(diff, opts.format, opts.failOn ?? 'none');
      return;
    }
    if (opts.diffRef) {
      const { baseLabel, headLabel, pairs } = collectGitDiffPairs(opts.diffRef);
      const diff = diffRepoFiles(pairs, baseLabel, headLabel);
      outputDiff(diff, opts.format, opts.failOn ?? 'none');
      return;
    }
    if (!opts.target) {
      printHelp();
      process.exitCode = 1;
      return;
    }

    const failOn: FailOn = opts.failOn ?? 'none';
    const absTarget = resolve(process.cwd(), opts.target);
    const root = statSync(absTarget).isDirectory() ? absTarget : resolve(absTarget, '..');
    const files: Array<{ filename: string; source: string }> = [];
    collectFiles(absTarget, root, files);

    if (files.length === 0) {
      console.error(`No .rt, .rs, .antt, or BUILD.bazel files found under ${opts.target}`);
      process.exitCode = 1;
      return;
    }

    const result = auditFiles(files);

    if (opts.format === 'json') {
      console.log(JSON.stringify(result, null, 2));
    } else if (opts.format === 'sarif') {
      console.log(JSON.stringify(buildSarifReport(result, VERSION), null, 2));
    } else if (opts.format === 'markdown') {
      console.log(result.markdown);
    } else if (opts.format === 'prompt') {
      if (result.files.length === 1) {
        console.log(result.files[0].fixPrompt);
      } else {
        const blocks = result.files
          .filter((f) => f.findings.length > 0)
          .map((f) => f.fixPrompt);
        if (blocks.length === 0) {
          console.log(
            `rattle-lens static audit passed across ${result.files.length} file(s) (Score ${result.score}/100, Grade ${result.grade}, 0 findings). Still verify with a real Rattle verdict and inspect NAME.verdict.axioms.`
          );
        } else {
          console.log(blocks.join('\n\n---\n\n'));
        }
      }
    } else {
      console.log(
        `rattle-lens v${VERSION} — ${result.files.length} file(s) scanned | Score ${result.score}/100 (Grade ${result.grade}) | Critical: ${result.critical}, High: ${result.high}, Medium: ${result.medium}`
      );
      for (const fileRes of result.files) {
        if (fileRes.findings.length === 0) {
          console.log(`\n${fileRes.file.filename} — clean (${fileRes.metrics.score}/100 Grade ${fileRes.metrics.grade})`);
          continue;
        }
        console.log(`\n${fileRes.file.filename} (${fileRes.metrics.score}/100 Grade ${fileRes.metrics.grade})`);
        for (const f of fileRes.findings) {
          console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} L${f.line}: ${f.title}`);
        }
      }
      console.log('\nNote: Static audit based on anthropics/rattle threat model docs (not an AnTT proof check).');
    }

    if (shouldFail(failOn, result)) {
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(`rattle-lens error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}

main();
