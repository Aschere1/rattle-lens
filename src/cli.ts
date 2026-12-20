import { existsSync, readFileSync, statSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { auditFile, auditFiles } from './core/analyzer';
import type { Severity } from './core/types';
import { collectFiles, isTargetFile } from './fs-scan';
import { startMcpServer } from './mcp';

const VERSION = '0.2.0';

function printHelp(): void {
  console.log(`rattle-lens v${VERSION}
Static contract visualizer, MCP server & threat-model auditor for Anthropic's Rattle language.

Usage:
  rattle-lens <file-or-dir> [options]
  rattle-lens --mcp
  rattle-lens --hook [--fail-on critical|high|medium]

Options:
  --format <text|json|markdown|prompt>
                                  Output format (default: text)
  --fail-on <critical|high|medium|none>
                                  Exit with code 1 if findings meet threshold (default: none; high in --hook)
  --mcp                           Run stdio MCP server (JSON-RPC 2.0, zero dependencies)
  --hook                          Run Claude Code PostToolUse hook reading JSON from stdin (exits 2 on block)
  --help, -h                      Show this help message
  --version, -v                   Show version

Note: Static analysis based on anthropics/rattle THREAT_MODEL docs, not an AnTT proof check.`);
}

type Format = 'text' | 'json' | 'markdown' | 'prompt';
type FailOn = Severity | 'none';

interface CliOptions {
  target?: string;
  format: Format;
  failOn?: FailOn;
  mcp: boolean;
  hook: boolean;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): CliOptions {
  let target: string | undefined;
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
    } else if (arg === '--format') {
      const val = argv[++i];
      if (val !== 'text' && val !== 'json' && val !== 'markdown' && val !== 'prompt') {
        throw new Error(`Invalid --format value "${val}". Expected text, json, markdown, or prompt.`);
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

  return { target, format, failOn, mcp, hook, help, version };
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
