import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { auditFiles } from './core/analyzer';
import type { Severity } from './core/types';

const VERSION = '0.1.0';

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'dist',
  'coverage',
  '.cache',
]);

function shouldIgnoreDir(name: string): boolean {
  return IGNORE_DIRS.has(name) || name.startsWith('bazel-');
}

function isTargetFile(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower.endsWith('.rt') ||
    lower.endsWith('.rs') ||
    lower.endsWith('.antt') ||
    lower.endsWith('.bzl') ||
    lower === 'build' ||
    lower === 'build.bazel'
  );
}

function collectFiles(targetPath: string, root: string, out: Array<{ filename: string; source: string }>): void {
  const st = statSync(targetPath);
  if (st.isFile()) {
    const source = readFileSync(targetPath, 'utf8');
    const rel = relative(root, targetPath) || targetPath.split('/').pop() || targetPath;
    out.push({ filename: rel, source });
    return;
  }

  if (st.isDirectory()) {
    const entries = readdirSync(targetPath, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!shouldIgnoreDir(entry.name)) {
          collectFiles(join(targetPath, entry.name), root, out);
        }
      } else if (entry.isFile() && isTargetFile(entry.name)) {
        const full = join(targetPath, entry.name);
        const rel = relative(root, full);
        out.push({ filename: rel, source: readFileSync(full, 'utf8') });
      }
    }
  }
}

function printHelp(): void {
  console.log(`rattle-lens v${VERSION}
Static contract visualizer & threat-model auditor for Anthropic's Rattle language.

Usage:
  rattle-lens <file-or-dir> [options]

Options:
  --format <text|json|markdown>   Output format (default: text)
  --fail-on <critical|high|medium|none>
                                  Exit with code 1 if findings meet threshold (default: none)
  --help, -h                      Show this help message
  --version, -v                   Show version

Note: Static analysis based on anthropics/rattle THREAT_MODEL docs, not an AnTT proof check.`);
}

type Format = 'text' | 'json' | 'markdown';
type FailOn = Severity | 'none';

function parseArgs(argv: string[]): { target?: string; format: Format; failOn: FailOn; help: boolean; version: boolean } {
  let target: string | undefined;
  let format: Format = 'text';
  let failOn: FailOn = 'none';
  let help = false;
  let version = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--version' || arg === '-v') {
      version = true;
    } else if (arg === '--format') {
      const val = argv[++i];
      if (val !== 'text' && val !== 'json' && val !== 'markdown') {
        throw new Error(`Invalid --format value "${val}". Expected text, json, or markdown.`);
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

  return { target, format, failOn, help, version };
}

function shouldFail(failOn: FailOn, counts: { critical: number; high: number; medium: number }): boolean {
  if (failOn === 'none') return false;
  if (failOn === 'critical') return counts.critical > 0;
  if (failOn === 'high') return counts.critical > 0 || counts.high > 0;
  return counts.critical > 0 || counts.high > 0 || counts.medium > 0;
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
    if (!opts.target) {
      printHelp();
      process.exitCode = 1;
      return;
    }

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

    if (shouldFail(opts.failOn, result)) {
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(`rattle-lens error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}

main();
