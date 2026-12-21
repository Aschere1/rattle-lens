import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { auditFile, auditFiles } from './core/analyzer';
import { diffRepoFiles } from './core/diff';
import type { Severity } from './core/types';
import { collectFiles } from './fs-scan';

const SERVER_NAME = 'rattle-lens';
const SERVER_VERSION = '0.3.0';
const DEFAULT_PROTOCOL_VERSION = '2024-11-05';

type JsonRpcId = string | number | null;
type FailOn = Severity | 'none';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: JsonRpcId;
  method?: string;
  params?: Record<string, unknown>;
}

const TOOL_DEFINITIONS = [
  {
    name: 'audit_rattle_code',
    description:
      'Audit an in-memory Rattle (.rt, .rs), BUILD.bazel, or .antt source string against 12 threat-model rules (RT-001 to RT-012) and return metrics, Markdown report, and an anti-cheat AI fix prompt.',
    inputSchema: {
      type: 'object',
      properties: {
        source: {
          type: 'string',
          description: 'Full source code text to audit.',
        },
        filename: {
          type: 'string',
          description:
            'Logical filename (used to detect .rt/.rs vs BUILD.bazel vs .antt rules). Defaults to snippet.rt.',
        },
      },
      required: ['source'],
    },
  },
  {
    name: 'audit_rattle_path',
    description:
      'Recursively audit a local Rattle file or repository directory and check whether findings meet a fail_on severity threshold.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'File or directory path on the local filesystem.',
        },
        fail_on: {
          type: 'string',
          enum: ['critical', 'high', 'medium', 'none'],
          description: 'Severity threshold for passed_threshold check. Defaults to high.',
        },
      },
      required: ['path'],
    },
  },
  {
    name: 'humanize_rattle_contracts',
    description:
      'Parse a Rattle source file and return plain-English translations of AnTT contract clauses, #![total]/#[never_panics] guarantees, ghost imports, and unsafe impl models.',
    inputSchema: {
      type: 'object',
      properties: {
        source: {
          type: 'string',
          description: 'Rattle (.rt or .rs) source text.',
        },
        filename: {
          type: 'string',
          description: 'Optional logical filename (defaults to snippet.rt).',
        },
      },
      required: ['source'],
    },
  },
  {
    name: 'diff_rattle_contracts',
    description:
      'Compare before/after Rattle (.rt, .rs), BUILD.bazel, or .antt source text for contract regressions (deleted ensures, dropped #[total]/#[never_panics], stricter requires, new trust bypasses, or modified clauses needing human review).',
    inputSchema: {
      type: 'object',
      properties: {
        before_source: {
          type: 'string',
          description: 'Baseline source code text.',
        },
        after_source: {
          type: 'string',
          description: 'Updated source code text.',
        },
        filename: {
          type: 'string',
          description: 'Optional logical filename (defaults to snippet.rt).',
        },
        fail_on: {
          type: 'string',
          enum: ['critical', 'high', 'medium', 'none'],
          description: 'Severity threshold for passed_threshold check. Defaults to high.',
        },
      },
      required: ['before_source', 'after_source'],
    },
  },
];

function meetsThreshold(
  failOn: FailOn,
  counts: { critical: number; high: number; medium: number }
): boolean {
  if (failOn === 'none') return false;
  if (failOn === 'critical') return counts.critical > 0;
  if (failOn === 'high') return counts.critical > 0 || counts.high > 0;
  return counts.critical > 0 || counts.high > 0 || counts.medium > 0;
}

function writeMessage(payload: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

function sendResult(id: JsonRpcId, result: unknown): void {
  writeMessage({ jsonrpc: '2.0', id, result });
}

function sendError(id: JsonRpcId, code: number, message: string): void {
  writeMessage({ jsonrpc: '2.0', id, error: { code, message } });
}

function textResult(text: string, isError = false): Record<string, unknown> {
  return isError
    ? { content: [{ type: 'text', text }], isError: true }
    : { content: [{ type: 'text', text }] };
}

function handleToolCall(name: string, args: Record<string, unknown>): Record<string, unknown> {
  if (name === 'audit_rattle_code') {
    const source = args.source;
    if (typeof source !== 'string') {
      return textResult('Invalid arguments: "source" must be a string.', true);
    }
    const filename =
      typeof args.filename === 'string' && args.filename.trim()
        ? args.filename.trim()
        : 'snippet.rt';

    const result = auditFile(filename, source);
    const payload = {
      filename: result.file.filename,
      metrics: result.metrics,
      findings: result.findings,
      markdown: result.markdown,
      ai_fix_prompt: result.fixPrompt,
    };
    return textResult(JSON.stringify(payload, null, 2));
  }

  if (name === 'audit_rattle_path') {
    const rawPath = args.path;
    if (typeof rawPath !== 'string' || !rawPath.trim()) {
      return textResult('Invalid arguments: "path" must be a non-empty string.', true);
    }

    const failOnRaw = args.fail_on;
    const failOn: FailOn =
      failOnRaw === 'critical' ||
      failOnRaw === 'high' ||
      failOnRaw === 'medium' ||
      failOnRaw === 'none'
        ? failOnRaw
        : 'high';

    const absTarget = resolve(process.cwd(), rawPath.trim());
    if (!existsSync(absTarget)) {
      return textResult(`Path not found: ${rawPath}`, true);
    }

    const root = statSync(absTarget).isDirectory() ? absTarget : resolve(absTarget, '..');
    const files: Array<{ filename: string; source: string }> = [];
    collectFiles(absTarget, root, files);

    if (files.length === 0) {
      return textResult(
        `No .rt, .rs, .antt, or BUILD.bazel files found under ${rawPath}`,
        true
      );
    }

    const repo = auditFiles(files);
    const failed = meetsThreshold(failOn, repo);
    const payload = {
      path: rawPath,
      files_scanned: repo.files.length,
      score: repo.score,
      grade: repo.grade,
      critical: repo.critical,
      high: repo.high,
      medium: repo.medium,
      total_findings: repo.totalFindings,
      fail_on: failOn,
      passed_threshold: !failed,
      markdown: repo.markdown,
    };
    return textResult(JSON.stringify(payload, null, 2));
  }

  if (name === 'humanize_rattle_contracts') {
    const source = args.source;
    if (typeof source !== 'string') {
      return textResult('Invalid arguments: "source" must be a string.', true);
    }
    const filename =
      typeof args.filename === 'string' && args.filename.trim()
        ? args.filename.trim()
        : 'snippet.rt';

    const result = auditFile(filename, source);
    const lines: string[] = [
      `# Contracts in \`${result.file.filename}\``,
      '',
    ];

    if (result.file.ghostImports.length > 0) {
      lines.push('## Ghost Imports');
      for (const g of result.file.ghostImports) {
        lines.push(`- L${g.line}: \`${g.raw}\``);
      }
      lines.push('');
    }

    if (result.file.unsafeImpls.length > 0) {
      lines.push('## Unsafe Models / Trait Impls');
      for (const impl of result.file.unsafeImpls) {
        const target = impl.targetType ? ` for ${impl.targetType}` : '';
        lines.push(`- L${impl.line}: \`unsafe impl ${impl.traitName}${target}\``);
        for (const gf of impl.ghostFields) {
          lines.push(`  - ghost \`${gf.name}\` (L${gf.line}): \`${gf.body}\``);
        }
      }
      lines.push('');
    }

    lines.push(`## Functions (${result.contracts.length})`);
    if (result.contracts.length === 0) {
      lines.push('No Rattle function declarations parsed.');
    } else {
      for (const fn of result.contracts) {
        lines.push(`### \`${fn.name}\` (L${fn.line})`);
        lines.push(`Signature: \`${fn.signature}\``);
        for (const g of fn.guarantees) {
          lines.push(`- Guarantee: ${g}`);
        }
        for (const w of fn.warnings) {
          lines.push(`- Warning: ${w}`);
        }
        for (const c of fn.clauses) {
          lines.push(`- L${c.clause.startLine}: ${c.plainEnglish}`);
        }
        lines.push('');
      }
    }

    return textResult(lines.join('\n').trim());
  }

  if (name === 'diff_rattle_contracts') {
    const beforeSource = args.before_source;
    const afterSource = args.after_source;
    if (typeof beforeSource !== 'string' || typeof afterSource !== 'string') {
      return textResult('Invalid arguments: "before_source" and "after_source" must be strings.', true);
    }
    const filename =
      typeof args.filename === 'string' && args.filename.trim()
        ? args.filename.trim()
        : 'snippet.rt';
    const failOnRaw = args.fail_on;
    const failOn: FailOn =
      failOnRaw === 'critical' ||
      failOnRaw === 'high' ||
      failOnRaw === 'medium' ||
      failOnRaw === 'none'
        ? failOnRaw
        : 'high';

    const diff = diffRepoFiles([{ filename, beforeSource, afterSource }], 'before', 'after');
    const failed = meetsThreshold(failOn, diff);
    const payload = {
      filename,
      critical: diff.critical,
      high: diff.high,
      medium: diff.medium,
      strengthened: diff.strengthened,
      total_regressions: diff.totalRegressions,
      fail_on: failOn,
      passed_threshold: !failed,
      items: diff.files[0]?.items ?? [],
      markdown: diff.markdown,
      ai_fix_prompt: diff.fixPrompt,
    };
    return textResult(JSON.stringify(payload, null, 2));
  }

  return textResult(`Unknown tool "${name}".`, true);
}

function handleMessage(msg: JsonRpcRequest): void {
  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
  const id: JsonRpcId = hasId ? (msg.id ?? null) : null;
  const method = typeof msg.method === 'string' ? msg.method : '';

  // Notifications have no id and must not receive a response.
  if (!hasId) {
    return;
  }

  if (method === 'initialize') {
    const requestedVersion =
      typeof msg.params?.protocolVersion === 'string'
        ? msg.params.protocolVersion
        : DEFAULT_PROTOCOL_VERSION;
    sendResult(id, {
      protocolVersion: requestedVersion,
      capabilities: { tools: {} },
      serverInfo: {
        name: SERVER_NAME,
        version: SERVER_VERSION,
      },
    });
    return;
  }

  if (method === 'ping') {
    sendResult(id, {});
    return;
  }

  if (method === 'tools/list') {
    sendResult(id, { tools: TOOL_DEFINITIONS });
    return;
  }

  if (method === 'tools/call') {
    const toolName = typeof msg.params?.name === 'string' ? msg.params.name : '';
    const args =
      msg.params?.arguments && typeof msg.params.arguments === 'object'
        ? (msg.params.arguments as Record<string, unknown>)
        : {};
    if (!toolName) {
      sendError(id, -32602, 'Missing tool name in tools/call.');
      return;
    }
    try {
      sendResult(id, handleToolCall(toolName, args));
    } catch (err) {
      sendResult(
        id,
        textResult(
          `Tool execution failed: ${err instanceof Error ? err.message : String(err)}`,
          true
        )
      );
    }
    return;
  }

  sendError(id, -32601, `Method not found: ${method}`);
}

export function startMcpServer(): void {
  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      sendError(null, -32700, 'Parse error: invalid JSON.');
      return;
    }
    handleMessage(parsed);
  });

  rl.on('close', () => {
    process.exit(0);
  });
}
