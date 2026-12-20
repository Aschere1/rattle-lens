import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'dist',
  'coverage',
  '.cache',
]);

export function shouldIgnoreDir(name: string): boolean {
  return IGNORE_DIRS.has(name) || name.startsWith('bazel-');
}

export function isTargetFile(name: string): boolean {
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

export function collectFiles(
  targetPath: string,
  root: string,
  out: Array<{ filename: string; source: string }>
): void {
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
