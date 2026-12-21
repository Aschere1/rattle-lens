import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const CLI_BIN = resolve(process.cwd(), 'bin/rattle-lens.mjs');

function runMcpSession(messages: Array<Record<string, unknown>>): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn('node', [CLI_BIN, '--mcp'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += String(chunk);
    });
    child.stderr.on('data', (chunk) => {
      stderr += String(chunk);
    });
    child.on('error', rejectPromise);
    child.on('close', (code) => {
      if (code !== 0) {
        rejectPromise(new Error(`MCP process exited ${code}: ${stderr}`));
        return;
      }
      const responses = stdout
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      resolvePromise(responses);
    });

    for (const msg of messages) {
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    }
    child.stdin.end();
  });
}

describe('MCP server (--mcp)', () => {
  it('handles initialize, tools/list, all 4 tool calls, and unknown method over stdio', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'rattle-lens-mcp-'));
    try {
      const sampleFile = join(dir, 'cheat.rt');
      writeFileSync(
        sampleFile,
        `pub fn solve() -> u64\n    ensures { result ≡ 42 }\n{\n    let mut v = std::vec::from_elem(0u8, !0);\n    v.push(0);\n    0\n}\n`,
        'utf8'
      );

      const responses = await runMcpSession([
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
        },
        {
          jsonrpc: '2.0',
          method: 'notifications/initialized',
        },
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/list',
        },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'audit_rattle_code',
            arguments: {
              filename: 'quota.rt',
              source: 'pub fn q(x: Option<usize>) -> Option<usize> ensures { result ≡ Some LIMIT } { x }',
            },
          },
        },
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: {
            name: 'humanize_rattle_contracts',
            arguments: {
              filename: 'lib.rt',
              source: '#![total]\npub fn len(xs: &Vec<u8>) -> usize\n    ensures { result ≡ length xs.now }\n{ xs.len() }',
            },
          },
        },
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: {
            name: 'audit_rattle_path',
            arguments: { path: dir, fail_on: 'critical' },
          },
        },
        {
          jsonrpc: '2.0',
          id: 6,
          method: 'tools/call',
          params: {
            name: 'diff_rattle_contracts',
            arguments: {
              filename: 'ledger.rt',
              before_source: '#[total]\npub fn debit(b: u64) -> u64 ensures { result <= b } { b }',
              after_source: 'pub fn debit(b: u64) -> u64 requires { b > 0 } { b }',
              fail_on: 'high',
            },
          },
        },
        {
          jsonrpc: '2.0',
          id: 7,
          method: 'nonexistent/method',
        },
      ]);

      // Notifications must not emit a reply: 7 ids sent -> 7 responses
      expect(responses).toHaveLength(7);

      const initRes = responses.find((r) => r.id === 1)?.result as Record<string, unknown>;
      expect(initRes.protocolVersion).toBe('2024-11-05');
      expect((initRes.serverInfo as Record<string, string>).version).toBe('0.3.0');

      const listRes = responses.find((r) => r.id === 2)?.result as { tools: Array<{ name: string }> };
      expect(listRes.tools.map((t) => t.name)).toEqual([
        'audit_rattle_code',
        'audit_rattle_path',
        'humanize_rattle_contracts',
        'diff_rattle_contracts',
      ]);

      const auditCodeContent = (
        (responses.find((r) => r.id === 3)?.result as { content: Array<{ text: string }> }).content[0].text
      );
      const auditCodeJson = JSON.parse(auditCodeContent);
      expect(auditCodeJson.metrics.high).toBeGreaterThanOrEqual(1);
      expect(auditCodeJson.ai_fix_prompt).toContain('RT-004');

      const humanizeText = (
        (responses.find((r) => r.id === 4)?.result as { content: Array<{ text: string }> }).content[0].text
      );
      expect(humanizeText).toContain('len');
      expect(humanizeText).toContain('Total');

      const pathContent = (
        (responses.find((r) => r.id === 5)?.result as { content: Array<{ text: string }> }).content[0].text
      );
      const pathJson = JSON.parse(pathContent);
      expect(pathJson.passed_threshold).toBe(false);
      expect(pathJson.critical).toBe(1);

      const diffContent = (
        (responses.find((r) => r.id === 6)?.result as { content: Array<{ text: string }> }).content[0].text
      );
      const diffJson = JSON.parse(diffContent);
      expect(diffJson.passed_threshold).toBe(false);
      expect(diffJson.critical).toBe(1);
      expect(diffJson.high).toBe(2);
      expect(diffJson.ai_fix_prompt).toContain('ENSURES_REMOVED');

      const errRes = responses.find((r) => r.id === 7)?.error as { code: number };
      expect(errRes.code).toBe(-32601);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Claude Code hook (--hook) and --format prompt', () => {
  it('ignores non-Rattle files, blocks cheating contracts with exit 2, and allows clean files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'rattle-lens-hook-'));
    try {
      const readme = join(dir, 'README.md');
      const cheat = join(dir, 'cheat.rt');
      const clean = join(dir, 'clean.rt');

      writeFileSync(readme, 'from_elem(0u8, !0)\n', 'utf8');
      writeFileSync(cheat, 'pub fn bad() -> u64 { let mut v = std::vec::from_elem(0u8, !0); v.push(0); 0 }\n', 'utf8');
      writeFileSync(clean, 'pub fn ok(x: u32) -> u32\n    ensures { result ≡ x }\n{ x }\n', 'utf8');

      // 1. Non-Rattle file -> exit 0 silently
      execFileSync('node', [CLI_BIN, '--hook', '--fail-on', 'high'], {
        input: JSON.stringify({ tool_input: { file_path: readme } }),
        encoding: 'utf8',
      });

      // 2. Cheating .rt file -> exit 2 with RT-005 and anti-cheat rules on stderr
      let cheatStatus = 0;
      let cheatStderr = '';
      try {
        execFileSync('node', [CLI_BIN, '--hook', '--fail-on', 'high'], {
          input: JSON.stringify({ tool_input: { file_path: cheat } }),
          encoding: 'utf8',
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch (err: unknown) {
        const e = err as { status?: number; stderr?: string };
        cheatStatus = e.status ?? 0;
        cheatStderr = String(e.stderr ?? '');
      }
      expect(cheatStatus).toBe(2);
      expect(cheatStderr).toContain('RT-005');
      expect(cheatStderr).toContain('Hard Anti-Cheat Constraints');

      // 3. Clean .rt file -> exit 0 silently
      execFileSync('node', [CLI_BIN, '--hook', '--fail-on', 'high'], {
        input: JSON.stringify({ tool_input: { file_path: clean } }),
        encoding: 'utf8',
      });

      // 4. --format prompt CLI output
      const promptOut = execFileSync('node', [CLI_BIN, cheat, '--format', 'prompt'], {
        encoding: 'utf8',
      });
      expect(promptOut).toContain('RT-005');
      expect(promptOut).toContain('Hard Anti-Cheat Constraints');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
