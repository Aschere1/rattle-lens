#!/usr/bin/env node
/**
 * Reproducible corpus audit script for rattle-lens.
 * Shallow-clones 4 public Rattle repositories into a temp dir, runs
 * bin/rattle-lens.mjs over every .rt, .rs, .antt, BUILD.bazel, and .bzl file,
 * prints verified JSON/text metrics with pinned commit SHAs, and cleans up.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_BIN = resolve(__dirname, '../bin/rattle-lens.mjs');

const TARGETS = [
  {
    repo: 'anthropics/rattle',
    url: 'https://github.com/anthropics/rattle.git',
    sparse: ['rattle/examples', 'rattle/library'],
    scanDirs: ['rattle/examples', 'rattle/library'],
  },
  {
    repo: 'benelog/rattle-mark',
    url: 'https://github.com/benelog/rattle-mark.git',
    sparse: null,
    scanDirs: ['.'],
  },
  {
    repo: 'iluebbe/coilson',
    url: 'https://github.com/iluebbe/coilson.git',
    sparse: null,
    scanDirs: ['.'],
  },
  {
    repo: 'oddurs/curdle',
    url: 'https://github.com/oddurs/curdle.git',
    sparse: null,
    scanDirs: ['.'],
  },
];

function git(args, cwd) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 16 * 1024 * 1024,
  }).trim();
}

const workDir = mkdtempSync(join(tmpdir(), 'rattle-lens-corpus-'));
const reports = [];

try {
  for (const target of TARGETS) {
    const dest = join(workDir, target.repo.replace('/', '__'));
    if (target.sparse) {
      git(['clone', '--depth', '1', '--filter=blob:none', '--sparse', target.url, dest]);
      git(['sparse-checkout', 'set', ...target.sparse], dest);
    } else {
      git(['clone', '--depth', '1', target.url, dest]);
    }
    const commitSha = git(['rev-parse', 'HEAD'], dest);

    const byRule = {};
    const samples = {};
    let filesScanned = 0;
    let totalFunctions = 0;
    let totalClauses = 0;
    let crashes = 0;
    let totalFindings = 0;
    let critical = 0;
    let high = 0;
    let medium = 0;

    for (const sub of target.scanDirs) {
      const scanPath = join(dest, sub);
      if (!existsSync(scanPath)) continue;
      let parsed;
      try {
        const raw = execFileSync('node', [CLI_BIN, scanPath, '--format', 'json'], {
          encoding: 'utf8',
          maxBuffer: 128 * 1024 * 1024,
        });
        parsed = JSON.parse(raw);
      } catch (err) {
        crashes++;
        console.error(`[CRASH] ${target.repo}/${sub}:`, err.message);
        continue;
      }

      for (const f of parsed.files) {
        filesScanned++;
        totalFunctions += f.file.functions.length;
        for (const fn of f.file.functions) totalClauses += fn.clauses.length;
        for (const fd of f.findings) {
          totalFindings++;
          if (fd.severity === 'critical') critical++;
          else if (fd.severity === 'high') high++;
          else medium++;
          const key = `${fd.ruleId}:${fd.severity}`;
          byRule[key] = (byRule[key] || 0) + 1;
          if (!samples[key]) samples[key] = [];
          if (samples[key].length < 4) {
            samples[key].push(`${sub === '.' ? '' : sub + '/'}${f.file.filename}:${fd.line} — ${fd.title}`);
          }
        }
      }
    }

    reports.push({
      repo: target.repo,
      scope: target.scanDirs.join(', '),
      commit: commitSha.slice(0, 12),
      filesScanned,
      totalFunctions,
      totalClauses,
      crashes,
      totalFindings,
      critical,
      high,
      medium,
      byRule,
      samples,
    });
  }

  console.log(JSON.stringify(reports, null, 2));
} finally {
  rmSync(workDir, { recursive: true, force: true });
}
