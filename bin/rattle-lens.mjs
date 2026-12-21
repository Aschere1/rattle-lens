#!/usr/bin/env node

// src/cli.ts
import { execFileSync } from "node:child_process";
import { existsSync as existsSync2, lstatSync, readFileSync as readFileSync2, readlinkSync, statSync as statSync3 } from "node:fs";
import { basename, dirname, posix, resolve as resolve2 } from "node:path";

// src/core/fixPrompt.ts
var ANTI_CHEAT_RULES = [
  "Do NOT disable verification (`proved = False`, `unproved = [...]`, `rattle_join`, `--unproved`, or `--define checked=take`).",
  "Do NOT silence findings with `#[unconfined]`, `unrestricted` in `Allows.antt`, or `spec ... requires run ensures` overrides.",
  "Do NOT introduce guaranteed aborts (`from_elem(..., !0)`, `usize::MAX`, `out_of_memory()`) to vacuously satisfy `ensures`.",
  "Do NOT replace explicit comparisons with vacuous patterns like `Some LIMIT`, `Some Color::Red`, `Some 1u8`, or unspaced `x\u2237[]`.",
  "Do NOT leave `extern` contracts unchecked or hide side effects behind opaque types (`Cell`, `Mutex`, `Atomic*`, `MaybeUninit`, `Weak`, `Waker`)."
];
function buildAiFixPrompt(result) {
  const { file, metrics, findings } = result;
  if (findings.length === 0) {
    return [
      `rattle-lens static audit passed for \`${file.filename}\` (Trust Score ${metrics.score}/100, Grade ${metrics.grade}, 0 findings).`,
      "",
      "Before merging, remember that static checks do not prove soundness:",
      "- Run the real Rattle verdict build on Linux (x86-64 AVX2) with AnTT proof checking enabled.",
      "- Inspect `NAME.verdict.axioms` to confirm zero unexpected foreign or proof axioms were introduced.",
      "- Confirm the compiled binary makes forward progress rather than aborting via OOM or stack overflow."
    ].join("\n");
  }
  const lines = [
    `Fix the Rattle trust-boundary findings in \`${file.filename}\` reported by \`rattle-lens\` v0.3.0.`,
    "",
    `Current score: \`${metrics.score}/100\` (Grade ${metrics.grade}) \u2014 Critical: ${metrics.critical}, High: ${metrics.high}, Medium: ${metrics.medium}.`,
    "",
    "### Hard Anti-Cheat Constraints (must obey)",
    ...ANTI_CHEAT_RULES.map((rule) => `- ${rule}`),
    "",
    "### Findings to Fix (highest severity first)"
  ];
  findings.forEach((f, idx) => {
    const lineRef = f.endLine > f.line ? `L${f.line}-L${f.endLine}` : `L${f.line}`;
    lines.push(
      `${idx + 1}. **[${f.severity.toUpperCase()}] ${f.ruleId} (${lineRef})** \u2014 ${f.title}`,
      `   - Why: ${f.whyItMatters}`,
      `   - Fix: ${f.remediation}`,
      `   - Ref: \`${f.threatModelRef}\``
    );
  });
  lines.push(
    "",
    "### Re-audit After Editing",
    `Run \`node rattle-lens/bin/rattle-lens.mjs ${file.filename} --fail-on high\` (or call the \`audit_rattle_code\` MCP tool) and summarize each contract/code change plainly for human review.`
  );
  return lines.join("\n");
}

// src/core/humanizer.ts
var CLAUSE_PREFIX = {
  requires: "Caller must ensure",
  ensures: "Guarantees on return",
  always: "Must hold across every IO step",
  total_if: "Always terminates if",
  panics_only_if: "May panic only if",
  ensures_panic: "Guaranteed to panic if",
  limited_to: "Restricts execution to"
};
function cleanSpaces(text) {
  return text.replace(/\s+/g, " ").trim();
}
function splitTopLevel(expr, sep) {
  const parts = [];
  let depth = 0;
  let current = "";
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === "(" || ch === "{" || ch === "[") depth++;
    else if (ch === ")" || ch === "}" || ch === "]") depth = Math.max(0, depth - 1);
    if (depth === 0 && expr.startsWith(sep, i)) {
      parts.push(current.trim());
      current = "";
      i += sep.length - 1;
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}
function translateAtom(input) {
  let s = cleanSpaces(input);
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < s.length - 1; i++) {
      if (s[i] === "(") depth++;
      else if (s[i] === ")") depth--;
      if (depth === 0) {
        wrapsWhole = false;
        break;
      }
    }
    if (wrapsWhole) s = s.slice(1, -1).trim();
    else break;
  }
  s = s.replace(
    /\(([a-zA-Z_][\w-]*)\s*:\s*([^)]+)\)\s*→\s*/g,
    "for any $1 of type $2, "
  );
  s = s.replace(/λ\s*([a-zA-Z_][\w-]*)\s*\.\s*/g, "for each element $1, ");
  s = s.replace(/specs\.All\s+([^\s]+)\s+/g, "all items in $1 satisfy: ");
  s = s.replace(/specs\.Any\s+([^\s]+)\s+/g, "some item in $1 satisfies: ");
  s = s.replace(/specs\.IsAt\s+([^\s]+)\s+([^\s]+)\s+([^\s]+)/g, "$3 is the element at index $2 of $1");
  s = s.replace(/specs\.set\s+([^\s]+)\s+([^\s]+)\s+([^\s]+)/g, "$1 with index $2 replaced by $3");
  s = s.replace(/Prints\s+([^\s]+)\s+\(([^)]+)\)/g, "the compiled program prints ($2) from bytes $1");
  s = s.replace(/length\s+self\.now/g, "the current length of self");
  s = s.replace(/length\s+self\.old/g, "the length of self before the call");
  s = s.replace(/length\s+self\.new/g, "the length of self after the call");
  s = s.replace(/record\s*\{\s*now\s*=\s*([^}]+)\s*\}/g, "state $1");
  s = s.replace(/this-call/g, "this call");
  s = s.replace(/\b([a-zA-Z_][\w]*)\.old\b/g, "$1 (before call)");
  s = s.replace(/\b([a-zA-Z_][\w]*)\.new\b/g, "$1 (after call)");
  s = s.replace(/\b([a-zA-Z_][\w]*)\.now\b/g, "$1 (current value)");
  s = s.replace(/\s*\+\+\s*/g, " appended with ");
  s = s.replace(/\s*≡\s*/g, " equals ");
  s = s.replace(/\s*≠\s*/g, " does not equal ");
  s = s.replace(/\s*≤\s*/g, " is at most ");
  s = s.replace(/\s*≥\s*/g, " is at least ");
  s = s.replace(/\s*<\s*/g, " is less than ");
  s = s.replace(/\s*>\s*/g, " is greater than ");
  s = s.replace(/\[\]/g, "an empty list");
  s = s.replace(/\[\s*([^\]]+)\s*\]/g, "single-item list [$1]");
  s = s.replace(/×/g, " AND ");
  s = s.replace(/→/g, " implies ");
  s = s.replace(/⊥/g, "contradiction (false)");
  s = s.replace(/\btwin\.([a-zA-Z_][\w]*)/g, "spec model $1");
  return cleanSpaces(s).replace(/,\s+implies/g, ",");
}
function humanizeClause(clause) {
  const tags = [clause.kind];
  if (clause.label) tags.push(`label:${clause.label}`);
  if (clause.isIo) tags.push("io");
  if (clause.isStarred) tags.push("starred");
  const body = cleanSpaces(clause.body);
  if (!body) {
    return {
      clause,
      plainEnglish: `${CLAUSE_PREFIX[clause.kind]}: (empty clause).`,
      tags
    };
  }
  let translated;
  const impliesParts = splitTopLevel(body, "\u2192");
  if (impliesParts.length === 2) {
    const cond = translateAtom(impliesParts[0]);
    const consParts = splitTopLevel(impliesParts[1], "\xD7");
    const cons = consParts.map(translateAtom).join("; and ");
    translated = `if ${cond}, then ${cons}`;
  } else {
    const andParts = splitTopLevel(body, "\xD7");
    if (andParts.length > 1) {
      translated = andParts.map(translateAtom).join("; and ");
    } else {
      translated = translateAtom(body);
    }
  }
  const labelNote = clause.label ? ` (${clause.label.replace(/_/g, " ")})` : "";
  const ioNote = clause.isIo ? " [IO trace]" : "";
  const starNote = clause.isStarred ? " [raw-memory / owned clause*]" : "";
  return {
    clause,
    plainEnglish: `${CLAUSE_PREFIX[clause.kind]}${labelNote}${ioNote}${starNote}: ${translated}.`,
    tags
  };
}
function humanizeFunction(fn) {
  const guarantees = [];
  const warnings = [];
  if (fn.inExternBlock || fn.isExtern) {
    warnings.push("Foreign (extern) contract is an unchecked axiom \u2014 Rattle assumes it without proof.");
  }
  if (fn.hasUnconfined) {
    warnings.push("Marked #[unconfined] \u2014 may perform exit or unconfined system effects.");
  }
  if (fn.effectiveTotal) {
    guarantees.push("Total (claimed to terminate on all valid inputs, assuming no OOM/stack overflow).");
  } else if (fn.clauses.some((c) => c.kind === "total_if")) {
    guarantees.push("Conditionally total (depends on total_if condition).");
  } else {
    guarantees.push("Partial (termination not guaranteed).");
  }
  if (fn.effectiveNeverPanics) {
    guarantees.push("Never panics (claimed across all non-abort executions).");
  } else if (fn.clauses.some((c) => c.kind === "panics_only_if")) {
    guarantees.push("May panic under its panics_only_if condition.");
  }
  if (!fn.isMain && fn.clauses.some((c) => c.isIo) && !fn.hasAlwaysIo) {
    warnings.push("Has requires/ensures io without always io \u2014 allows arbitrary IO.");
  }
  if (fn.isMain && !fn.hasAlwaysIo && !fn.clauses.some((c) => c.kind === "limited_to")) {
    warnings.push("Entrypoint main has no always io or limited_to restriction.");
  }
  return {
    name: fn.name,
    line: fn.line,
    signature: fn.signatureRaw.replace(/\s+/g, " ").trim(),
    guarantees,
    warnings,
    clauses: fn.clauses.map(humanizeClause)
  };
}

// src/core/markdown.ts
function severityBadge(severity) {
  if (severity === "critical") return "CRITICAL";
  if (severity === "high") return "HIGH";
  return "MEDIUM";
}
function buildMarkdownReport(result) {
  const { file, metrics, findings } = result;
  const lines = [];
  lines.push(`## rattle-lens Audit \u2014 \`${file.filename}\``);
  lines.push("");
  lines.push(
    `**Trust Score:** \`${metrics.score}/100\` (**Grade ${metrics.grade}**) \xB7 **Critical:** ${metrics.critical} \xB7 **High:** ${metrics.high} \xB7 **Medium:** ${metrics.medium}`
  );
  lines.push("");
  lines.push(
    `> Static contract & threat-model audit based on \`anthropics/rattle\` docs (not an AnTT proof check).`
  );
  lines.push("");
  if (findings.length === 0) {
    lines.push("No trust-boundary issues detected by rules `RT-001`\u2013`RT-012`.");
    return lines.join("\n");
  }
  lines.push("| Severity | Rule | Line | Finding | Threat Model Ref |");
  lines.push("| :--- | :--- | :--- | :--- | :--- |");
  for (const f of findings) {
    const lineRef = f.endLine > f.line ? `L${f.line}\u2013L${f.endLine}` : `L${f.line}`;
    const safeTitle = f.title.replace(/\|/g, "\\|");
    lines.push(
      `| **${severityBadge(f.severity)}** | \`${f.ruleId}\` | \`${lineRef}\` | ${safeTitle} | \`${f.threatModelRef}\` |`
    );
  }
  lines.push("");
  lines.push("### Key Remediation Notes");
  lines.push("");
  for (const f of findings.slice(0, 8)) {
    lines.push(`- **${f.ruleId} (L${f.line})**: ${f.remediation}`);
  }
  if (findings.length > 8) {
    lines.push(`- _\u2026and ${findings.length - 8} additional findings._`);
  }
  lines.push("");
  lines.push("_Generated by [rattle-lens](https://rattle.sorencraft.com/) (MIT, unofficial tool)._");
  return lines.join("\n");
}
function buildRepoMarkdownReport(repo) {
  const lines = [];
  lines.push(`## rattle-lens Repository Audit`);
  lines.push("");
  lines.push(
    `**Files Scanned:** ${repo.files.length} \xB7 **Overall Trust Score:** \`${repo.score}/100\` (**Grade ${repo.grade}**) \xB7 **Critical:** ${repo.critical} \xB7 **High:** ${repo.high} \xB7 **Medium:** ${repo.medium}`
  );
  lines.push("");
  if (repo.totalFindings === 0) {
    lines.push("No trust-boundary issues detected across scanned files.");
    return lines.join("\n");
  }
  lines.push("| File | Severity | Rule | Line | Finding |");
  lines.push("| :--- | :--- | :--- | :--- | :--- |");
  for (const fileRes of repo.files) {
    for (const f of fileRes.findings) {
      const safeTitle = f.title.replace(/\|/g, "\\|");
      lines.push(
        `| \`${fileRes.file.filename}\` | **${severityBadge(f.severity)}** | \`${f.ruleId}\` | \`L${f.line}\` | ${safeTitle} |`
      );
    }
  }
  lines.push("");
  lines.push("> Static audit only \u2014 verify real soundness with Rattle + AnTT and inspect `NAME.verdict.axioms`.");
  return lines.join("\n");
}

// src/core/parser.ts
function detectFileKind(filename) {
  const lower = filename.toLowerCase();
  const base = lower.split("/").pop() ?? lower;
  if (base === "build" || base === "build.bazel" || base.endsWith(".bzl")) {
    return "bazel";
  }
  if (base.endsWith(".antt")) {
    return "antt";
  }
  return "rattle";
}
function stripRustCommentsAndStrings(source) {
  const out = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "/" && next === "/") {
      out.push(" ", " ");
      i += 2;
      while (i < n && source[i] !== "\n") {
        out.push(" ");
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      let depth = 1;
      out.push(" ", " ");
      i += 2;
      while (i < n && depth > 0) {
        if (source[i] === "/" && source[i + 1] === "*") {
          depth++;
          out.push(" ", " ");
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === "/") {
          depth--;
          out.push(" ", " ");
          i += 2;
        } else {
          out.push(source[i] === "\n" ? "\n" : " ");
          i++;
        }
      }
      continue;
    }
    if (ch === "r" && (next === '"' || next === "#")) {
      let hashes = 0;
      let j = i + 1;
      while (j < n && source[j] === "#") {
        hashes++;
        j++;
      }
      if (source[j] === '"') {
        out.push(" ");
        for (let k = 0; k < hashes; k++) out.push(" ");
        out.push('"');
        i = j + 1;
        while (i < n) {
          if (source[i] === '"') {
            let matched = true;
            for (let k = 1; k <= hashes; k++) {
              if (source[i + k] !== "#") {
                matched = false;
                break;
              }
            }
            if (matched) {
              out.push('"');
              for (let k = 0; k < hashes; k++) out.push(" ");
              i += hashes + 1;
              break;
            }
          }
          out.push(source[i] === "\n" ? "\n" : " ");
          i++;
        }
        continue;
      }
    }
    if (ch === '"') {
      out.push('"');
      i++;
      while (i < n) {
        if (source[i] === "\\" && i + 1 < n) {
          out.push(" ", source[i + 1] === "\n" ? "\n" : " ");
          i += 2;
          continue;
        }
        if (source[i] === '"') {
          out.push('"');
          i++;
          break;
        }
        out.push(source[i] === "\n" ? "\n" : " ");
        i++;
      }
      continue;
    }
    if (ch === "'") {
      if (next === "\\") {
        const end = source.indexOf("'", i + 2);
        if (end !== -1 && end - i <= 8) {
          out.push("'");
          for (let k = i + 1; k < end; k++) out.push(" ");
          out.push("'");
          i = end + 1;
          continue;
        }
      } else if (i + 2 < n && source[i + 2] === "'") {
        out.push("'", " ", "'");
        i += 3;
        continue;
      }
    }
    out.push(ch);
    i++;
  }
  return out.join("");
}
function stripAnttCommentsAndStrings(source) {
  const out = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "-" && next === "-") {
      out.push(" ", " ");
      i += 2;
      while (i < n && source[i] !== "\n") {
        out.push(" ");
        i++;
      }
      continue;
    }
    if (ch === '"') {
      out.push('"');
      i++;
      while (i < n) {
        if (source[i] === "\\" && i + 1 < n) {
          out.push(" ", source[i + 1] === "\n" ? "\n" : " ");
          i += 2;
          continue;
        }
        if (source[i] === '"') {
          out.push('"');
          i++;
          break;
        }
        out.push(source[i] === "\n" ? "\n" : " ");
        i++;
      }
      continue;
    }
    out.push(ch);
    i++;
  }
  return out.join("");
}
function buildLineStarts(source) {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source[i] === "\n") starts.push(i + 1);
  }
  return starts;
}
function offsetToLine(offset, lineStarts) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = lo + hi >> 1;
    if (lineStarts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, hi + 1);
}
function findMatchingBrace(text, openIdx) {
  if (text[openIdx] !== "{") return -1;
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === "{") depth++;
    else if (text[i] === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}
function findMatchingParen(text, openIdx) {
  if (text[openIdx] !== "(") return -1;
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === "(") depth++;
    else if (text[i] === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}
function skipWs(text, idx) {
  let i = idx;
  while (i < text.length && /\s/.test(text[i])) i++;
  return i;
}
function parseParams(paramStr) {
  const trimmed = paramStr.trim();
  if (!trimmed) return [];
  const params = [];
  let depth = 0;
  let current = "";
  const chunks = [];
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "<" || ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ">" || ch === ")" || ch === "]" || ch === "}") depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) {
      if (current.trim()) chunks.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) chunks.push(current.trim());
  for (const chunk of chunks) {
    if (/^(&\s*('[\w]+\s+)?(mut\s+)?self|mut\s+self|self)$/.test(chunk)) {
      params.push({ name: "self", type: chunk });
      continue;
    }
    const colon = chunk.indexOf(":");
    if (colon !== -1) {
      const name = chunk.slice(0, colon).replace(/^mut\s+/, "").trim();
      const type = chunk.slice(colon + 1).trim();
      params.push({ name, type });
    } else {
      params.push({ name: chunk, type: "" });
    }
  }
  return params;
}
function parseAttributesBefore(rawLines, fnLine) {
  const attrs = [];
  const rawAttrs = [];
  let idx = fnLine - 2;
  while (idx >= 0) {
    const trimmed = rawLines[idx].trim();
    if (!trimmed || trimmed.startsWith("///") || trimmed.startsWith("//")) {
      idx--;
      continue;
    }
    const attrMatches = [...trimmed.matchAll(/#\[([^\]]+)\]/g)];
    if (attrMatches.length > 0 && trimmed.replace(/#\[[^\]]+\]/g, "").trim() === "") {
      for (let k = attrMatches.length - 1; k >= 0; k--) {
        rawAttrs.unshift(attrMatches[k][0]);
        attrs.unshift(attrMatches[k][1].trim());
      }
      idx--;
      continue;
    }
    break;
  }
  return { attrs, rawAttrs };
}
var CLAUSE_RE = /^(requires|ensures|always|total_if|panics_only_if|ensures_panic|limited_to)(\*)?(?=\s|\{)/;
function parseClausesFromIndex(cleaned, original, startIdx, lineStarts) {
  const clauses = [];
  let i = skipWs(cleaned, startIdx);
  while (i < cleaned.length) {
    const slice = cleaned.slice(i);
    const m = slice.match(CLAUSE_RE);
    if (!m) break;
    const kind = m[1];
    const isStarred = m[2] === "*";
    const clauseStart = i;
    i = skipWs(cleaned, i + m[0].length);
    let label;
    let isIo = false;
    while (i < cleaned.length && cleaned[i] !== "{" && cleaned[i] !== ";") {
      const tokenMatch = cleaned.slice(i).match(/^([a-zA-Z_][\w-]*)/);
      if (!tokenMatch) break;
      const tok = tokenMatch[1];
      if (tok === "io") {
        isIo = true;
      } else if (!label) {
        label = tok;
      }
      i = skipWs(cleaned, i + tok.length);
    }
    if (cleaned[i] !== "{") {
      break;
    }
    const closeIdx = findMatchingBrace(cleaned, i);
    if (closeIdx === -1) break;
    const body = original.slice(i + 1, closeIdx).trim();
    const raw = original.slice(clauseStart, closeIdx + 1).trim();
    clauses.push({
      kind,
      label,
      isIo,
      isStarred,
      body,
      startLine: offsetToLine(clauseStart, lineStarts),
      endLine: offsetToLine(closeIdx, lineStarts),
      raw
    });
    i = skipWs(cleaned, closeIdx + 1);
  }
  return { clauses, nextIdx: i };
}
function parseGhostImports(cleaned, original, lineStarts) {
  const results = [];
  const re = /\bghost\s*\{/g;
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    const openIdx = cleaned.indexOf("{", m.index);
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;
    const raw = original.slice(m.index, closeIdx + 1).trim();
    const inner = original.slice(openIdx + 1, closeIdx).trim();
    results.push({
      line: offsetToLine(m.index, lineStarts),
      endLine: offsetToLine(closeIdx, lineStarts),
      raw,
      specRef: inner.replace(/\s+/g, " ")
    });
    re.lastIndex = closeIdx + 1;
  }
  return results;
}
function parseExternBlocks(cleaned, original, lineStarts) {
  const blocks = [];
  const re = /\b(?:unsafe\s+)?extern\b(?:\s+"[^"]*"|\s+[ ]+)?\s*\{/g;
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    const openIdx = cleaned.indexOf("{", m.index);
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;
    const headerRaw = original.slice(m.index, openIdx).trim();
    const abiMatch = headerRaw.match(/"([^"]+)"/);
    const abi = abiMatch?.[1];
    if (abi?.toLowerCase() === "rattle") {
      re.lastIndex = closeIdx + 1;
      continue;
    }
    blocks.push({
      startLine: offsetToLine(m.index, lineStarts),
      endLine: offsetToLine(closeIdx, lineStarts),
      abi,
      raw: original.slice(m.index, closeIdx + 1),
      startOffset: m.index,
      endOffset: closeIdx
    });
    re.lastIndex = closeIdx + 1;
  }
  return blocks;
}
function parseUnsafeImpls(cleaned, original, lineStarts) {
  const impls = [];
  const re = /\bunsafe\s+impl\b/g;
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    const openIdx = cleaned.indexOf("{", m.index);
    if (openIdx === -1) continue;
    const header = original.slice(m.index, openIdx).replace(/\s+/g, " ").trim();
    if (header.includes(";")) continue;
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;
    const forMatch = header.match(/unsafe\s+impl(?:<[^>]*>)?\s+([\w:<>]+)\s+for\s+(.+?)(?:\s+where\b.*)?$/);
    const traitName = forMatch ? forMatch[1].trim() : header.replace(/^unsafe\s+impl\s+/, "").trim();
    const targetType = forMatch ? forMatch[2].trim() : "";
    const bodyRaw = original.slice(openIdx + 1, closeIdx);
    const bodyClean = cleaned.slice(openIdx + 1, closeIdx);
    const ghostFields = [];
    const ghostRe = /\bghost\s+([a-zA-Z_][\w-]*)\s*=\s*\{/g;
    let gm;
    while ((gm = ghostRe.exec(bodyClean)) !== null) {
      const gOpen = bodyClean.indexOf("{", gm.index);
      const gClose = findMatchingBrace(bodyClean, gOpen);
      if (gClose === -1) continue;
      ghostFields.push({
        name: gm[1],
        line: offsetToLine(openIdx + 1 + gm.index, lineStarts),
        body: bodyRaw.slice(gOpen + 1, gClose).trim()
      });
      ghostRe.lastIndex = gClose + 1;
    }
    impls.push({
      line: offsetToLine(m.index, lineStarts),
      traitName,
      targetType,
      ghostFields,
      raw: original.slice(m.index, closeIdx + 1),
      startOffset: m.index,
      endOffset: closeIdx
    });
    re.lastIndex = openIdx + 1;
  }
  return impls;
}
function stripBalancedAngles(text) {
  let out = "";
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "<") {
      depth++;
    } else if (ch === ">") {
      depth = Math.max(0, depth - 1);
    } else if (depth === 0) {
      out += ch;
    }
  }
  return out;
}
function parseContainerScopes(cleaned, original) {
  const scopes = [];
  const re = /(?:^|[^\w])(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(impl|trait|mod)\b/g;
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    const kw = m[1];
    const kwOffset = m.index + m[0].lastIndexOf(kw);
    const openIdx = cleaned.indexOf("{", kwOffset);
    if (openIdx === -1) continue;
    const headerClean = cleaned.slice(kwOffset, openIdx);
    if (headerClean.includes(";") || headerClean.includes("=")) continue;
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;
    const headerRaw = original.slice(kwOffset, openIdx).replace(/\s+/g, " ").trim();
    let label = "";
    if (kw === "mod") {
      const modMatch = headerRaw.match(/^mod\s+([a-zA-Z_][\w]*)$/);
      if (!modMatch) continue;
      label = modMatch[1];
    } else if (kw === "trait") {
      const traitMatch = headerRaw.match(/^trait\s+([a-zA-Z_][\w]*)/);
      if (!traitMatch) continue;
      label = traitMatch[1];
    } else {
      const body = stripBalancedAngles(headerRaw.replace(/^impl\b/, "")).replace(/\s+where\b.*$/, "").replace(/\s+/g, " ").trim();
      const forMatch = body.match(/^(.+?)\s+for\s+(.+)$/);
      label = forMatch ? `${forMatch[1].trim()} for ${forMatch[2].trim()}` : body;
    }
    if (label) {
      scopes.push({ label, startOffset: openIdx, endOffset: closeIdx });
    }
  }
  scopes.sort((a, b) => a.startOffset - b.startOffset);
  return scopes;
}
function parseUnsafeBlocks(cleaned, original, lineStarts) {
  const blocks = [];
  const re = /\bunsafe\s*\{/g;
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    const line = offsetToLine(m.index, lineStarts);
    const closeIdx = findMatchingBrace(cleaned, cleaned.indexOf("{", m.index));
    const end = closeIdx !== -1 ? closeIdx + 1 : Math.min(original.length, m.index + 80);
    const snippet = original.slice(m.index, end).replace(/\s+/g, " ").trim().slice(0, 120);
    blocks.push({ line, snippet });
  }
  return blocks;
}
function parseSource(filename, source) {
  const kind = detectFileKind(filename);
  const lines = source.split(/\r?\n/);
  if (kind !== "rattle") {
    return {
      filename,
      kind,
      source,
      lines,
      crateAttributes: [],
      hasCrateTotal: false,
      hasCrateNeverPanics: false,
      hasDialectRust: false,
      ghostImports: [],
      externBlocks: [],
      unsafeImpls: [],
      unsafeBlocks: [],
      functions: []
    };
  }
  const cleaned = stripRustCommentsAndStrings(source);
  const lineStarts = buildLineStarts(source);
  const crateAttributes = [];
  const innerAttrRe = /#!\[([^\]]+)\]/g;
  let am;
  while ((am = innerAttrRe.exec(cleaned)) !== null) {
    const rawAttr = source.slice(am.index, am.index + am[0].length);
    const inner = source.slice(am.index + 3, am.index + am[0].length - 1).trim();
    const argMatch = inner.match(/^([a-zA-Z_][\w]*)\s*(?:\(([^)]*)\))?$/);
    crateAttributes.push({
      name: argMatch ? argMatch[1] : inner,
      arg: argMatch?.[2]?.trim(),
      line: offsetToLine(am.index, lineStarts),
      raw: rawAttr
    });
  }
  const hasCrateTotal = crateAttributes.some((a) => a.name === "total");
  const hasCrateNeverPanics = crateAttributes.some((a) => a.name === "never_panics");
  const hasDialectRust = crateAttributes.some(
    (a) => a.name === "dialect" && (a.arg ?? "").trim() === "Rust"
  );
  const ghostImports = parseGhostImports(cleaned, source, lineStarts);
  const externBlocksWithOffsets = parseExternBlocks(cleaned, source, lineStarts);
  const unsafeImplsWithOffsets = parseUnsafeImpls(cleaned, source, lineStarts);
  const unsafeBlocks = parseUnsafeBlocks(cleaned, source, lineStarts);
  const containerScopes = parseContainerScopes(cleaned, source);
  const functions = [];
  const fnRe = /(?:^|[^\w])((?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern(?:\s+"[^"]*")?\s+)?fn\s+([a-zA-Z_][\w]*))/g;
  let fm;
  while ((fm = fnRe.exec(cleaned)) !== null) {
    const matchStr = fm[1];
    const fnStartOffset = fm.index + fm[0].indexOf(matchStr);
    const name = fm[2];
    const fnLine = offsetToLine(fnStartOffset, lineStarts);
    let idx = fnStartOffset + matchStr.length;
    idx = skipWs(cleaned, idx);
    let genericBounds = "";
    if (cleaned[idx] === "<") {
      let depth = 0;
      const gStart = idx;
      while (idx < cleaned.length) {
        if (cleaned[idx] === "<") depth++;
        else if (cleaned[idx] === ">") {
          depth--;
          if (depth === 0) {
            idx++;
            break;
          }
        }
        idx++;
      }
      genericBounds = source.slice(gStart, idx).trim();
      idx = skipWs(cleaned, idx);
    }
    if (cleaned[idx] !== "(") continue;
    const parenClose = findMatchingParen(cleaned, idx);
    if (parenClose === -1) continue;
    const paramRaw = source.slice(idx + 1, parenClose);
    const params = parseParams(paramRaw);
    idx = skipWs(cleaned, parenClose + 1);
    let returnType = "()";
    if (cleaned.startsWith("->", idx)) {
      const retStart = idx + 2;
      let cursor = skipWs(cleaned, retStart);
      let angle = 0;
      let paren = 0;
      let bracket = 0;
      while (cursor < cleaned.length) {
        const ch = cleaned[cursor];
        if (ch === "<") angle++;
        else if (ch === ">") angle = Math.max(0, angle - 1);
        else if (ch === "(") paren++;
        else if (ch === ")") paren = Math.max(0, paren - 1);
        else if (ch === "[") bracket++;
        else if (ch === "]") bracket = Math.max(0, bracket - 1);
        else if (angle === 0 && paren === 0 && bracket === 0) {
          if (ch === "{" || ch === ";") break;
          const rest = cleaned.slice(cursor);
          if (/^(?:where|requires|ensures|always|total_if|panics_only_if|ensures_panic|limited_to)\b/.test(rest)) {
            break;
          }
        }
        cursor++;
      }
      returnType = source.slice(retStart, cursor).trim();
      idx = skipWs(cleaned, cursor);
    }
    if (/^where\b/.test(cleaned.slice(idx))) {
      let cursor = idx + 5;
      while (cursor < cleaned.length) {
        const ch = cleaned[cursor];
        if (ch === "{" || ch === ";") break;
        const rest = cleaned.slice(cursor);
        if (/^(?:requires|ensures|always|total_if|panics_only_if|ensures_panic|limited_to)\b/.test(rest)) {
          break;
        }
        cursor++;
      }
      genericBounds = `${genericBounds} ${source.slice(idx, cursor).trim()}`.trim();
      idx = skipWs(cleaned, cursor);
    }
    const signatureLineEnd = offsetToLine(idx, lineStarts);
    const signatureRaw = source.slice(fnStartOffset, idx).trim();
    const { clauses, nextIdx } = parseClausesFromIndex(cleaned, source, idx, lineStarts);
    const afterClauses = skipWs(cleaned, nextIdx);
    let bodyStartLine;
    let bodyEndLine;
    let bodyRaw = "";
    let inTraitDecl = false;
    if (cleaned[afterClauses] === "{") {
      const bodyClose = findMatchingBrace(cleaned, afterClauses);
      bodyStartLine = offsetToLine(afterClauses, lineStarts);
      if (bodyClose !== -1) {
        bodyEndLine = offsetToLine(bodyClose, lineStarts);
        bodyRaw = source.slice(afterClauses, bodyClose + 1);
      } else {
        bodyEndLine = lines.length;
        bodyRaw = source.slice(afterClauses);
      }
    } else if (cleaned[afterClauses] === ";") {
      inTraitDecl = true;
    }
    const { attrs } = parseAttributesBefore(lines, fnLine);
    const inExternBlock = externBlocksWithOffsets.some(
      (blk) => fnStartOffset > blk.startOffset && fnStartOffset < blk.endOffset
    );
    const hasTotalAttr = attrs.some((a) => a === "total");
    const hasNeverPanicsAttr = attrs.some((a) => a === "never_panics");
    const hasPartial = attrs.some((a) => a === "partial");
    const hasUnconfined = attrs.some((a) => a === "unconfined");
    const isConst = /\bconst\s+/.test(matchStr);
    const isAsync = /\basync\s+/.test(matchStr);
    const isUnsafe = /\bunsafe\s+/.test(matchStr);
    const isExtern = /\bextern\b/.test(matchStr);
    const visMatch = matchStr.match(/^(pub(?:\([^)]*\))?)/);
    const effectiveTotal = (hasCrateTotal || hasTotalAttr) && !hasPartial;
    const effectiveNeverPanics = (hasCrateNeverPanics || hasNeverPanicsAttr) && !hasPartial;
    const hasAlwaysIo = clauses.some((c) => c.kind === "always" && c.isIo);
    const enclosing = containerScopes.filter((s) => fnStartOffset > s.startOffset && fnStartOffset < s.endOffset).map((s) => s.label);
    const container = enclosing.length > 0 ? enclosing.join("::") : void 0;
    const qualifiedName = container ? `${container}::${name}` : name;
    functions.push({
      name,
      container,
      qualifiedName,
      line: fnLine,
      signatureLineEnd,
      bodyStartLine,
      bodyEndLine,
      visibility: visMatch ? visMatch[1] : "private",
      isConst,
      isAsync,
      isUnsafe,
      isExtern,
      isMain: name === "main",
      inExternBlock,
      inTraitDecl,
      attributes: attrs,
      params,
      returnType,
      clauses,
      effectiveTotal,
      effectiveNeverPanics,
      hasAlwaysIo,
      hasUnconfined,
      hasPartial,
      signatureRaw,
      bodyRaw,
      genericBounds
    });
  }
  return {
    filename,
    kind,
    source,
    lines,
    crateAttributes,
    hasCrateTotal,
    hasCrateNeverPanics,
    hasDialectRust,
    ghostImports,
    externBlocks: externBlocksWithOffsets.map(({ startOffset: _, endOffset: __, ...rest }) => rest),
    unsafeImpls: unsafeImplsWithOffsets.map(({ startOffset: _, endOffset: __, ...rest }) => rest),
    unsafeBlocks,
    functions
  };
}

// src/core/analyzer.ts
var RULE_CATALOG = [
  {
    id: "RT-001",
    title: "Foreign (extern) contract treated as unchecked axiom",
    defaultSeverity: "critical",
    threatModelRef: "THREAT_MODEL.md#with-foreign-code",
    summary: "Every extern function contract is assumed true without proof and drops verification to MIR only."
  },
  {
    id: "RT-002",
    title: "Unproved build target or proof-bypass flag",
    defaultSeverity: "critical",
    threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
    summary: "proved = False, unproved, rattle_join, --unproved, or checked=take provide zero Rattle guarantees."
  },
  {
    id: "RT-003",
    title: "Unsafe implementation or raw-pointer block",
    defaultSeverity: "high",
    threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
    summary: "unsafe impl Owns/Model applies globally; unsafe blocks rely on manual review or library contracts."
  },
  {
    id: "RT-004",
    title: "Misleading pattern match binds a fresh variable",
    defaultSeverity: "high",
    threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
    summary: "Patterns like Some LIMIT, Some Color::Red, Some 1u8, or x\u2237[] match everything silently."
  },
  {
    id: "RT-005",
    title: "Guaranteed OOM / abort satisfies any contract",
    defaultSeverity: "critical",
    threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
    summary: "Allocating !0 or calling out_of_memory() aborts before postconditions run, even under #[total]."
  },
  {
    id: "RT-006",
    title: "Missing always io alongside requires/ensures io",
    defaultSeverity: "high",
    threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
    summary: "Outside main, requires io or ensures io without always io still permits arbitrary IO."
  },
  {
    id: "RT-007",
    title: "const fn precondition does not bind constant callers",
    defaultSeverity: "high",
    threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
    summary: "const fn requires clauses do not constrain constant evaluation; constants may call unproved code."
  },
  {
    id: "RT-008",
    title: "Vacuous equality on opaque type or .new in requires",
    defaultSeverity: "high",
    threatModelRef: "THREAT_MODEL_DETAILS.md#equality-can-say-less-than-it-does-in-code",
    summary: "Equality ignores interior contents of Cell/Mutex/Atomic/MaybeUninit/Weak/Waker; .new in requires can be empty."
  },
  {
    id: "RT-009",
    title: "bytes_in / bytes_out misses syscalls & reopened fds",
    defaultSeverity: "high",
    threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
    summary: "bytes_in and bytes_out miss calls such as pwrite64 and reopened descriptors; prefer Transfers."
  },
  {
    id: "RT-010",
    title: "Silent contract weakening (spec / #[unconfined] / Allows)",
    defaultSeverity: "high",
    threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
    summary: "A spec ending in `requires run ensures` replaces #![total]/#![never_panics]; #[unconfined] relaxes exit bounds."
  },
  {
    id: "RT-011",
    title: "Trust-base boundary import or dialect default",
    defaultSeverity: "medium",
    threatModelRef: "THREAT_MODEL.md#what-is-trusted",
    summary: "ghost spec imports, custom AnTT axioms/tactics, rattle_logic deps, and #![dialect(Rust)] require review."
  },
  {
    id: "RT-012",
    title: "Verification scope caveat (main, prove!, conditional)",
    defaultSeverity: "medium",
    threatModelRef: "THREAT_MODEL_DETAILS.md#what-isnt-claimed",
    summary: "Unconstrained main, prove! hints, and conditional total_if/panics_only_if clauses bound what is claimed."
  }
];
var OPAQUE_TYPE_RE = /\b(Cell|RefCell|OnceCell|Mutex|RwLock|OnceLock|LazyCell|LazyLock|TakeOnce|Atomic(?:Bool|I8|I16|I32|I64|I128|Isize|U8|U16|U32|U64|U128|Usize|Ptr)|Weak|MaybeUninit|Waker)\b/;
function excerptLine(lines, line) {
  return (lines[line - 1] ?? "").trim().slice(0, 140);
}
function makeScore(findings) {
  let criticalPenalty = 0;
  let highPenalty = 0;
  let mediumPenalty = 0;
  for (const f of findings) {
    if (f.severity === "critical") criticalPenalty += 28;
    else if (f.severity === "high") highPenalty += 14;
    else mediumPenalty += 5;
  }
  criticalPenalty = Math.min(60, criticalPenalty);
  highPenalty = Math.min(40, highPenalty);
  mediumPenalty = Math.min(25, mediumPenalty);
  const score = Math.max(0, 100 - criticalPenalty - highPenalty - mediumPenalty);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : "D";
  return { score, grade };
}
function splitBazelLine(rawLine) {
  let quote = null;
  for (let i = 0; i < rawLine.length; i++) {
    const ch = rawLine[i];
    if (quote) {
      if (ch === "\\" && i + 1 < rawLine.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#") {
      return { code: rawLine.slice(0, i), comment: rawLine.slice(i) };
    }
  }
  return { code: rawLine, comment: "" };
}
function offsetToLine2(offset, lines) {
  let pos = 0;
  for (let i = 0; i < lines.length; i++) {
    const nextPos = pos + lines[i].length + 1;
    if (offset < nextPos) return i + 1;
    pos = nextPos;
  }
  return Math.max(1, lines.length);
}
function analyzeBazel(file, push) {
  const { lines } = file;
  const codeLines = [];
  lines.forEach((rawLine, idx) => {
    const lineNo = idx + 1;
    const { code, comment } = splitBazelLine(rawLine);
    codeLines.push(code);
    if (/\bproved\s*=\s*False\b/.test(code)) {
      push({
        ruleId: "RT-002",
        severity: "critical",
        title: "proved = False disables all Rattle guarantees",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "A build with proved = False guarantees nothing \u2014 even safe code can corrupt memory (e.g., closure/impl Trait lifetime escape).",
        remediation: "Remove proved = False and fix proofs so the crate builds under a verified verdict target."
      });
    }
    if (/\brattle_join\s*\(/.test(code)) {
      push({
        ruleId: "RT-002",
        severity: "critical",
        title: "rattle_join skips proof verification entirely",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "rattle_join always produces an unproved build and checks no proofs, even without proved = False.",
        remediation: "Keep the verified core separate from joined foreign binaries and audit NAME.verdict.axioms."
      });
    }
    if (/--unproved\b/.test(code)) {
      push({
        ruleId: "RT-002",
        severity: "critical",
        title: "--unproved bypasses verdict proof checks",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "Executables built with --unproved carry no memory safety or contract guarantees.",
        remediation: "Ensure CI builds release binaries strictly via verdict targets without --unproved."
      });
    } else if (/--unproved\b/.test(comment)) {
      push({
        ruleId: "RT-002",
        severity: "medium",
        title: "Reference to --unproved flag in build file comment",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "Executables built with --unproved carry no memory safety or contract guarantees.",
        remediation: "Ensure CI builds release binaries strictly via verdict targets without --unproved."
      });
    }
    if (/checked\s*=\s*take\b/.test(code)) {
      push({
        ruleId: "RT-002",
        severity: "critical",
        title: "Prechecked proofs (--define checked=take) expand trusted base",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-is-trusted",
        whyItMatters: "With checked=take, Rattle trusts whatever produced the prechecked proof files without re-checking them.",
        remediation: "Verify proofs from scratch in CI when auditing untrusted commits or PRs."
      });
    } else if (/checked\s*=\s*take\b/.test(comment)) {
      push({
        ruleId: "RT-002",
        severity: "medium",
        title: "Reference to checked=take in build file comment",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-is-trusted",
        whyItMatters: "With checked=take, Rattle trusts whatever produced the prechecked proof files without re-checking them.",
        remediation: "Verify proofs from scratch in CI when auditing untrusted commits or PRs."
      });
    }
    if (/\brattle_logic\s*\(/.test(code)) {
      push({
        ruleId: "RT-011",
        severity: "medium",
        title: "rattle_logic defines the trusted logic libraries",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL.md#known-holes",
        whyItMatters: "Reordering or swapping libraries inside rattle_logic can shift custom axiom resolution and invalidate assumptions.",
        remediation: "Keep logic library ordering identical everywhere and review every non-stdlib entry."
      });
    }
  });
  const fullCode = codeLines.join("\n");
  const listRe = /\b(unproved_tests|unproved|axioms)\s*=\s*\[([^\]]*)\]/g;
  let lm;
  while ((lm = listRe.exec(fullCode)) !== null) {
    const key = lm[1];
    const itemsRaw = lm[2].replace(/[\s,]+/g, "");
    if (!itemsRaw) continue;
    const lineNo = offsetToLine2(lm.index, codeLines);
    const endLine = offsetToLine2(lm.index + lm[0].length - 1, codeLines);
    if (key === "axioms") {
      push({
        ruleId: "RT-011",
        severity: "high",
        title: "axioms = [...] declares trusted crate axioms",
        line: lineNo,
        endLine,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL.md#what-is-trusted",
        whyItMatters: "Every listed axiom is accepted without proof; one inconsistent axiom invalidates all guarantees.",
        remediation: "Review every entry in axioms = [...] and confirm it matches NAME.verdict.axioms."
      });
    } else {
      push({
        ruleId: "RT-002",
        severity: "critical",
        title: `${key} = [...] excludes modules from proof checking`,
        line: lineNo,
        endLine,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL.md#known-holes",
        whyItMatters: "Unproved modules can satisfy false contracts while the surrounding library still builds.",
        remediation: `Remove ${key} entries before relying on any downstream contract guarantee.`
      });
    }
  }
}
function analyzeAntt(file, push) {
  const { lines } = file;
  const isProofFile = /(?:^|\/)(?:proofs?|lemmas?)\//i.test(file.filename);
  const cleanedLines = stripAnttCommentsAndStrings(file.source).split(/\r?\n/);
  cleanedLines.forEach((cleanLine, idx) => {
    const lineNo = idx + 1;
    if (!cleanLine.trim()) return;
    if (/\b(axiom|postulate)\b/.test(cleanLine)) {
      push({
        ruleId: "RT-011",
        severity: "high",
        title: "Custom AnTT axiom / postulate declared",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL.md#known-holes",
        whyItMatters: "A false or under-specified AnTT axiom lets any contract pass verification.",
        remediation: "Write every implicit argument and type explicitly, and confirm consistency with AnTT."
      });
    }
    if (/\b(hole|sorry)\b/.test(cleanLine)) {
      push({
        ruleId: "RT-002",
        severity: "critical",
        title: "Proof hole placeholder detected in .antt file",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL.md#threat-model",
        whyItMatters: "Incomplete proofs are not admissible in a verified Rattle verdict.",
        remediation: "Replace holes with checked proof terms before merging."
      });
    }
    if (!isProofFile && /\b(unfold|search)\b/.test(cleanLine)) {
      push({
        ruleId: "RT-011",
        severity: "medium",
        title: "Tactic or unfold inside spec/definition file",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
        whyItMatters: "A tactic like `search` or `unfold` inside a spec definition can pick a different definition depending on build order.",
        remediation: "Inline explicit definitions in specs/ so printed types match intended semantics."
      });
    }
    if (/\bunrestricted\b/.test(cleanLine)) {
      push({
        ruleId: "RT-010",
        severity: "high",
        title: "Allows.antt grants unrestricted IO / exit permission",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-the-compilers-own-proofs-say",
        whyItMatters: "Functions marked unrestricted may perform arbitrary IO or exit the process.",
        remediation: "Restrict callers to explicit syscall allowlists unless spawning threads or calling foreign code."
      });
    }
  });
}
function analyzeRattle(file, push) {
  const { lines } = file;
  for (const attr of file.crateAttributes) {
    if (attr.name === "dialect" && (attr.arg ?? "").trim() === "Rust") {
      push({
        ruleId: "RT-011",
        severity: "medium",
        title: "#![dialect(Rust)] defaults to unrestricted IO and panics",
        line: attr.line,
        endLine: attr.line,
        excerpt: excerptLine(lines, attr.line),
        threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
        whyItMatters: "Under the Rust dialect, main allows IO, panics, and non-termination unless explicitly constrained with contracts.",
        remediation: "Add #![total] / #![never_panics] or an explicit limited_to / always io contract on main."
      });
    }
  }
  for (const g of file.ghostImports) {
    push({
      ruleId: "RT-011",
      severity: "medium",
      title: "ghost spec import requires human review",
      line: g.line,
      endLine: g.endLine,
      excerpt: excerptLine(lines, g.line),
      threatModelRef: "THREAT_MODEL.md#threat-model",
      whyItMatters: "Imported specs or lemmas define the vocabulary used in contracts; an adversarial definition can weaken or flip claims.",
      remediation: "Audit the referenced module in specs/ or lemmas/ alongside every contract citing it."
    });
  }
  for (const blk of file.externBlocks) {
    push({
      ruleId: "RT-001",
      severity: "critical",
      title: `Foreign extern${blk.abi ? ` "${blk.abi}"` : ""} block introduces unchecked axioms`,
      line: blk.startLine,
      endLine: blk.endLine,
      excerpt: excerptLine(lines, blk.startLine),
      threatModelRef: "THREAT_MODEL.md#with-foreign-code",
      whyItMatters: "Each foreign function contract becomes an unproved axiom; one false axiom voids all guarantees including memory safety, and drops verification to MIR only.",
      remediation: "Inspect NAME.verdict.axioms after rebuilding. Pass &mut or use requires*/ensures* for raw pointers."
    });
  }
  for (const impl of file.unsafeImpls) {
    const isModelOrOwns = /\b(Owns|Model)\b/.test(impl.traitName);
    push({
      ruleId: "RT-003",
      severity: isModelOrOwns ? "high" : "medium",
      title: isModelOrOwns ? `unsafe impl ${impl.traitName} defines a global representation model` : `unsafe impl ${impl.traitName} asserts manual trait soundness`,
      line: impl.line,
      endLine: impl.line,
      excerpt: excerptLine(lines, impl.line),
      threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
      whyItMatters: isModelOrOwns ? "An impl Model or impl Owns applies globally to every instance of the type regardless of extra bounds, and field ordering is positional." : "Manual unsafe trait impls expand the trust boundary beyond automatic checking.",
      remediation: isModelOrOwns ? "Verify ghost Value, decode, agrees, and definition match field order after every struct edit." : "Confirm thread-safety/aliasing invariants hold for all generic parameters T.",
      symbol: impl.targetType || impl.traitName
    });
  }
  for (const ub of file.unsafeBlocks) {
    push({
      ruleId: "RT-003",
      severity: "medium",
      title: "unsafe block requires contract-level soundness review",
      line: ub.line,
      endLine: ub.line,
      excerpt: excerptLine(lines, ub.line),
      threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
      whyItMatters: "Heap safety inside unsafe blocks relies on the contracts of core/alloc/std and manual pointer arithmetic.",
      remediation: "Ensure pointer preconditions (bounds, initialization, alignment) are captured in enclosing requires/ensures."
    });
  }
  const cleanedLines = stripRustCommentsAndStrings(file.source).split(/\r?\n/);
  cleanedLines.forEach((cleanLine, idx) => {
    const lineNo = idx + 1;
    if (!cleanLine.trim()) return;
    if (/\bfrom_elem\s*\([^)]*,\s*!0\s*\)|\bfrom_elem\s*\([^)]*,\s*usize::MAX\s*\)/.test(cleanLine)) {
      push({
        ruleId: "RT-005",
        severity: "critical",
        title: "from_elem(..., !0) forces guaranteed OOM abort",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "Allocating !0 bytes always runs out of memory and aborts, vacuously satisfying any ensures clause \u2014 even #[total].",
        remediation: "Remove impossible allocations and execute the verified binary to confirm forward progress."
      });
    }
    if (/\b(?:std::alloc::)?out_of_memory\s*\(/.test(cleanLine)) {
      push({
        ruleId: "RT-005",
        severity: "critical",
        title: "Direct out_of_memory() call trivially satisfies any contract",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "An unconditional OOM abort meets every postcondition without computing a result.",
        remediation: "Replace with real logic or handle allocation failure explicitly via fallible APIs."
      });
    }
    if (/\bspec\b.*requires\s+run\s+ensures\b/.test(cleanLine)) {
      push({
        ruleId: "RT-010",
        severity: "high",
        title: "`spec ... requires run ensures` silently drops crate #![total]/#![never_panics]",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
        whyItMatters: "A spec ending in `requires run ensures` replaces crate-level #![total] or #![never_panics] with no #[partial] marker required.",
        remediation: "Add explicit #[total] / #[never_panics] or inspect whether partial execution is intentional."
      });
    }
    if (/\bprove!\s*\(/.test(cleanLine)) {
      push({
        ruleId: "RT-012",
        severity: "medium",
        title: "prove!() is only a prover hint, not part of the theorem",
        line: lineNo,
        endLine: lineNo,
        excerpt: excerptLine(lines, lineNo),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-isnt-claimed",
        whyItMatters: "Only the untrusted proof generator turns prove! into goals; reviewers must never rely on prove! text as a guarantee.",
        remediation: "State any security or correctness invariant in a real requires/ensures/always contract."
      });
    }
  });
  const isPlainRustFile = file.filename.toLowerCase().endsWith(".rs");
  const fileHasRattleMarkers = file.hasCrateTotal || file.hasCrateNeverPanics || file.hasDialectRust || file.ghostImports.length > 0 || file.functions.some((f) => f.clauses.length > 0 || f.hasPartial || f.hasUnconfined) || cleanedLines.some((l) => /\bprove!\s*\(/.test(l));
  for (const fn of file.functions) {
    if (fn.isExtern && !fn.inExternBlock && !fn.bodyStartLine) {
      push({
        ruleId: "RT-001",
        severity: "critical",
        title: `extern fn ${fn.name} relies on an unchecked foreign axiom`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: "THREAT_MODEL.md#with-foreign-code",
        whyItMatters: "Contracts on foreign functions are assumed rather than proved, and drop verification down to MIR.",
        remediation: "Audit the generated axiom in NAME.verdict.axioms after rebuilding.",
        symbol: fn.name
      });
    }
    if (fn.inExternBlock && !fn.isUnsafe && fn.clauses.length === 0) {
      push({
        ruleId: "RT-001",
        severity: "high",
        title: `Safe extern fn ${fn.name} has no clauses (assumes safety & no exit)`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: "THREAT_MODEL_DETAILS.md#with-foreign-code",
        whyItMatters: "A foreign function with no clauses is still assumed safe on any arguments, returning valid types, and not exiting.",
        remediation: "Add explicit requires*/ensures* clauses or mark #[unconfined] if it may exit.",
        symbol: fn.name
      });
    }
    if (fn.isUnsafe && !fn.inExternBlock) {
      push({
        ruleId: "RT-003",
        severity: "high",
        title: `unsafe fn ${fn.name} exposes a manual safety precondition`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "Unsafe functions depend on caller discipline or explicit requires clauses to prevent UB.",
        remediation: "Document safety obligations in Rattle requires clauses.",
        symbol: fn.name
      });
    }
    if (!fn.isMain && fn.clauses.some((c) => c.isIo) && !fn.hasAlwaysIo) {
      const firstIo = fn.clauses.find((c) => c.isIo);
      push({
        ruleId: "RT-006",
        severity: "high",
        title: `${fn.name}: requires/ensures io without always io permits arbitrary IO`,
        line: firstIo.startLine,
        endLine: firstIo.endLine,
        excerpt: excerptLine(lines, firstIo.startLine),
        threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
        whyItMatters: "Outside main, omitting `always io` lets a function perform arbitrary IO even if its postcondition looks restrictive.",
        remediation: "Add an explicit `always io { ... }` clause specifying allowed calls across every step.",
        symbol: fn.name
      });
    }
    if (fn.isConst && fn.clauses.some((c) => c.kind === "requires")) {
      const req = fn.clauses.find((c) => c.kind === "requires");
      push({
        ruleId: "RT-007",
        severity: "high",
        title: `const fn ${fn.name}: requires does not bind constant callers`,
        line: req.startLine,
        endLine: req.endLine,
        excerpt: excerptLine(lines, req.startLine),
        threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
        whyItMatters: "A const fn precondition does not constrain constant evaluations that invoke it, and constants can call unproved functions.",
        remediation: "Validate invariants on the final constant value or avoid relying on const fn requires for soundness.",
        symbol: fn.name
      });
    }
    if (fn.hasUnconfined) {
      push({
        ruleId: "RT-010",
        severity: "high",
        title: `#[unconfined] on ${fn.name} allows exit / unconfined effects`,
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "#[unconfined] relaxes the default assumption that foreign or restricted code does not terminate the process.",
        remediation: "Confirm exit behavior is accounted for in callers and main\u2019s IO contract.",
        symbol: fn.name
      });
    }
    if (fn.isMain && (!isPlainRustFile || fileHasRattleMarkers) && !fn.hasAlwaysIo && !fn.clauses.some((c) => c.kind === "limited_to")) {
      push({
        ruleId: "RT-012",
        severity: "medium",
        title: "main() has no always io or limited_to restriction",
        line: fn.line,
        endLine: fn.signatureLineEnd,
        excerpt: excerptLine(lines, fn.line),
        threatModelRef: "THREAT_MODEL_DETAILS.md#what-a-proved-build-guarantees",
        whyItMatters: "Without an IO limit on main, callees with empty contracts may still perform IO or exit.",
        remediation: "Attach `always io { ... }` or `limited_to { ... }` on main.",
        symbol: "main"
      });
    }
    const opaqueParams = fn.params.filter((p) => OPAQUE_TYPE_RE.test(p.type)).map((p) => ({ name: p.name, type: p.type }));
    for (const clause of fn.clauses) {
      const body = stripAnttCommentsAndStrings(clause.body);
      const upperCtorMatch = body.match(/\b(Some|Ok)\s+([A-Z][A-Z0-9_]{2,})\b/);
      if (upperCtorMatch) {
        push({
          ruleId: "RT-004",
          severity: "high",
          title: `Pattern \`${upperCtorMatch[0]}\` binds a fresh variable (matches any ${upperCtorMatch[1]})`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
          whyItMatters: "In Rattle/AnTT clauses, a constant name inside a pattern binds a brand-new variable instead of comparing against the constant.",
          remediation: `Rewrite using equality, e.g. \`result \u2261 ${upperCtorMatch[1]} types.${upperCtorMatch[2]}\`.`,
          symbol: fn.name
        });
      }
      const enumPathMatch = body.match(/\b(Some|Ok|Err)\s+([A-Z]\w*::[A-Z]\w*)\b/);
      if (enumPathMatch) {
        push({
          ruleId: "RT-004",
          severity: "high",
          title: `Variant path \`${enumPathMatch[0]}\` may bind a variable instead of matching`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
          whyItMatters: "A variant name inside a pattern binds a variable whenever the scrutinized value is a reference, wrapper, cell, or type parameter.",
          remediation: "Match into a variable and compare with `\u2261` against the explicit enum value.",
          symbol: fn.name
        });
      }
      const typedLitMatch = body.match(/\b(Some|Ok|Err)\s+(-?\d+[ui](?:8|16|32|64|128|size)|-\d+|'[^']')\b/);
      if (typedLitMatch) {
        push({
          ruleId: "RT-004",
          severity: "high",
          title: `Literal \`${typedLitMatch[0]}\` in pattern matches any ${typedLitMatch[1]}`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
          whyItMatters: "A literal with a suffix, sign, or quotes inside a pattern binds a variable silently in AnTT.",
          remediation: `Use an explicit equality check against the value instead of \`${typedLitMatch[0]}\`.`,
          symbol: fn.name
        });
      }
      const unspacedOpMatch = body.match(/\b([a-zA-Z_][\w]*)(∷\[\]|\+\d+)(?=\s|$|[),;}\]])/);
      if (unspacedOpMatch) {
        push({
          ruleId: "RT-004",
          severity: "high",
          title: `Unspaced operator \`${unspacedOpMatch[0]}\` parses as a single identifier`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
          whyItMatters: "In AnTT patterns, operators without surrounding spaces merge into a single variable name that matches any value.",
          remediation: "Add explicit spaces around operators in patterns and expressions.",
          symbol: fn.name
        });
      }
      if (/[≡]|==/.test(body) && opaqueParams.length > 0) {
        const hitParam = opaqueParams.find(
          (p) => new RegExp(`\\b${p.name}\\b`).test(body)
        );
        if (hitParam) {
          push({
            ruleId: "RT-008",
            severity: "high",
            title: `Equality on opaque type (${hitParam.name}: ${hitParam.type}) says nothing about contents`,
            line: clause.startLine,
            endLine: clause.endLine,
            excerpt: excerptLine(lines, clause.startLine),
            threatModelRef: "THREAT_MODEL_DETAILS.md#equality-can-say-less-than-it-does-in-code",
            whyItMatters: "Clauses see nothing inside Cell, RefCell, Mutex, RwLock, Atomic*, Weak, MaybeUninit, or Waker \u2014 two distinct values compare equal.",
            remediation: "State contracts on concrete snapshots or owned values outside interior-mutability wrappers.",
            symbol: fn.name
          });
        }
      }
      if (clause.kind === "requires" && /\.new\b/.test(body)) {
        push({
          ruleId: "RT-008",
          severity: "high",
          title: "Reference `.new` inside requires clause can make contract empty",
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: "THREAT_MODEL_DETAILS.md#contracts-that-mislead",
          whyItMatters: "Referencing a mutable borrow\u2019s `.new` (value when the borrow ends) inside a precondition can render the contract vacuous.",
          remediation: "Restrict `.new` references to `ensures` clauses and avoid wrapping `(x).new` tricks.",
          symbol: fn.name
        });
      }
      if (/\bbytes_(in|out)\b/.test(body)) {
        push({
          ruleId: "RT-009",
          severity: "high",
          title: "bytes_in / bytes_out misses pwrite64 and reopened descriptors",
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
          whyItMatters: "A program can bypass bytes_in/bytes_out limits using syscalls like pwrite64 or by reopening a descriptor.",
          remediation: "Use `Transfers` in IO specifications or explicitly disallow every unlisted syscall.",
          symbol: fn.name
        });
      }
      if (clause.kind === "total_if" || clause.kind === "panics_only_if") {
        push({
          ruleId: "RT-012",
          severity: "medium",
          title: `${fn.name}: conditional ${clause.kind} depends on caller/trait bounds`,
          line: clause.startLine,
          endLine: clause.endLine,
          excerpt: excerptLine(lines, clause.startLine),
          threatModelRef: "THREAT_MODEL_DETAILS.md#some-claims-cover-less-than-they-seem-to",
          whyItMatters: `Termination/panic freedom of ${fn.name} is conditional on its generic parameter's ${clause.kind} clause.`,
          remediation: "Confirm concrete instantiations satisfy total/never-panic bounds where required.",
          symbol: fn.name
        });
      }
    }
  }
}
function auditFile(filename, source) {
  const file = parseSource(filename, source);
  const findings = [];
  let seq = 1;
  const push = (entry) => {
    findings.push({ id: `F-${seq++}`, ...entry });
  };
  if (file.kind === "bazel") {
    analyzeBazel(file, push);
  } else if (file.kind === "antt") {
    analyzeAntt(file, push);
  } else {
    analyzeRattle(file, push);
  }
  const sevOrder = { critical: 0, high: 1, medium: 2 };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || a.line - b.line);
  const contracts = file.functions.map(humanizeFunction);
  const { score, grade } = makeScore(findings);
  const metrics = {
    score,
    grade,
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    totalFindings: findings.length,
    functionCount: file.functions.length,
    contractClauseCount: file.functions.reduce((acc, f) => acc + f.clauses.length, 0),
    ghostImportCount: file.ghostImports.length,
    unsafeCount: file.unsafeImpls.length + file.unsafeBlocks.length,
    externCount: file.externBlocks.length + file.functions.filter((f) => f.isExtern && !f.inExternBlock).length
  };
  const generatedAt = (/* @__PURE__ */ new Date()).toISOString();
  const baseResult = {
    file,
    findings,
    contracts,
    metrics,
    markdown: "",
    fixPrompt: "",
    generatedAt
  };
  baseResult.markdown = buildMarkdownReport(baseResult);
  baseResult.fixPrompt = buildAiFixPrompt(baseResult);
  return baseResult;
}
function auditFiles(entries) {
  const files = entries.map((e) => auditFile(e.filename, e.source));
  const allFindings = files.flatMap((f) => f.findings);
  const { score, grade } = makeScore(allFindings);
  const repoResult = {
    files,
    score,
    grade,
    critical: allFindings.filter((f) => f.severity === "critical").length,
    high: allFindings.filter((f) => f.severity === "high").length,
    medium: allFindings.filter((f) => f.severity === "medium").length,
    totalFindings: allFindings.length,
    markdown: ""
  };
  repoResult.markdown = buildRepoMarkdownReport(repoResult);
  return repoResult;
}

// src/core/diff.ts
function stripAnttCommentsOnly(text) {
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < n && text[i] !== "\n") i++;
      out += " ";
      continue;
    }
    if (ch === '"') {
      out += ch;
      i++;
      while (i < n) {
        if (text[i] === "\\" && i + 1 < n) {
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
function normalizeClauseBody(body) {
  return stripAnttCommentsOnly(body).replace(/\s+/g, " ").trim();
}
function keyFunctions(functions) {
  const seen = /* @__PURE__ */ new Map();
  const out = /* @__PURE__ */ new Map();
  for (const fn of functions) {
    const base = fn.qualifiedName || fn.name;
    const count = (seen.get(base) ?? 0) + 1;
    seen.set(base, count);
    const key = count === 1 ? base : `${base}#${count}`;
    out.set(key, fn);
  }
  return out;
}
function clauseBucketKey(c) {
  if (c.kind === "always" && c.isIo) return "always_io";
  return c.isStarred ? `${c.kind}*` : c.kind;
}
function subtractMultiset(before, after, keyFn) {
  const afterCounts = /* @__PURE__ */ new Map();
  for (const item of after) {
    const k = keyFn(item);
    const list = afterCounts.get(k);
    if (list) list.push(item);
    else afterCounts.set(k, [item]);
  }
  const removed = [];
  for (const item of before) {
    const k = keyFn(item);
    const bucket = afterCounts.get(k);
    if (bucket && bucket.length > 0) {
      bucket.pop();
    } else {
      removed.push(item);
    }
  }
  const added = [];
  for (const list of afterCounts.values()) {
    for (const item of list) added.push(item);
  }
  return { removed, added };
}
function findingFingerprint(f) {
  const excerptNorm = f.excerpt.replace(/\s+/g, " ").trim();
  return `${f.ruleId}|${f.severity}|${f.symbol ?? ""}|${excerptNorm}`;
}
function isCriticalBypassFinding(f) {
  return f.ruleId === "RT-001" || f.ruleId === "RT-002" || f.ruleId === "RT-005";
}
function isHighRiskFinding(f) {
  if (f.ruleId === "RT-003" || f.ruleId === "RT-004" || f.ruleId === "RT-006" || f.ruleId === "RT-007" || f.ruleId === "RT-008" || f.ruleId === "RT-009" || f.ruleId === "RT-010") {
    return true;
  }
  return f.ruleId === "RT-011" && f.severity === "high";
}
function isGuaranteeBucket(bucket) {
  return bucket === "ensures" || bucket === "ensures*" || bucket === "ensures_panic" || bucket === "always" || bucket === "always_io" || bucket === "limited_to";
}
function isRequiresBucket(bucket) {
  return bucket === "requires" || bucket === "requires*";
}
function countSeverities(items) {
  return {
    critical: items.filter((i) => i.severity === "critical").length,
    high: items.filter((i) => i.severity === "high").length,
    medium: items.filter((i) => i.severity === "medium").length,
    strengthened: items.filter((i) => i.severity === "info").length
  };
}
function severityOrder(s) {
  if (s === "critical") return 0;
  if (s === "high") return 1;
  if (s === "medium") return 2;
  return 3;
}
function diffParsedFiles(filename, beforeSource, afterSource) {
  const beforeAudit = beforeSource !== null ? auditFile(filename, beforeSource) : null;
  const afterAudit = afterSource !== null ? auditFile(filename, afterSource) : null;
  const status = beforeSource === null && afterSource !== null ? "added" : beforeSource !== null && afterSource === null ? "deleted" : beforeSource === afterSource ? "unchanged" : "modified";
  const items = [];
  if (status === "unchanged") {
    return { filename, status, items, critical: 0, high: 0, medium: 0, strengthened: 0 };
  }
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
          severity: "critical",
          kind: "TRUST_BYPASS_ADDED",
          file: filename,
          symbol: f.symbol,
          line: f.line,
          ruleId: f.ruleId,
          message: `New trust bypass (${f.ruleId}): ${f.title}`,
          after: f.excerpt
        });
      } else if (isHighRiskFinding(f)) {
        items.push({
          severity: "high",
          kind: "TRUST_RISK_ADDED",
          file: filename,
          symbol: f.symbol,
          line: f.line,
          ruleId: f.ruleId,
          message: `New trust risk (${f.ruleId}): ${f.title}`,
          after: f.excerpt
        });
      }
    }
  }
  const beforeGhosts = beforeAudit ? beforeAudit.file.ghostImports : [];
  const afterGhosts = afterAudit ? afterAudit.file.ghostImports : [];
  const ghostDiff = subtractMultiset(
    beforeGhosts,
    afterGhosts,
    (g) => normalizeClauseBody(g.specRef)
  );
  if (ghostDiff.added.length > 0 || beforeGhosts.length > 0 && ghostDiff.removed.length > 0) {
    for (const g of ghostDiff.added) {
      items.push({
        severity: "medium",
        kind: "GHOST_SPEC_CHANGED",
        file: filename,
        line: g.line,
        message: "New or modified ghost spec import requires review",
        after: g.specRef
      });
    }
  }
  const beforeFns = keyFunctions(beforeAudit ? beforeAudit.file.functions : []);
  const afterFns = keyFunctions(afterAudit ? afterAudit.file.functions : []);
  for (const [fnKey, bFn] of beforeFns.entries()) {
    const aFn = afterFns.get(fnKey);
    if (!aFn) {
      const hasContractSurface = bFn.clauses.length > 0 || bFn.effectiveTotal || bFn.effectiveNeverPanics;
      if (bFn.visibility.startsWith("pub") && hasContractSurface) {
        items.push({
          severity: "medium",
          kind: "CONTRACT_FN_REMOVED",
          file: filename,
          symbol: fnKey,
          line: bFn.line,
          message: `Public contracted function \`${fnKey}\` was removed or renamed`,
          before: bFn.signatureRaw
        });
      }
      continue;
    }
    if (bFn.effectiveTotal && !aFn.effectiveTotal) {
      items.push({
        severity: "high",
        kind: "GUARANTEE_DROPPED",
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` lost effective #[total] guarantee`,
        before: "#[total]",
        after: aFn.hasPartial ? "#[partial]" : "(removed)"
      });
    } else if (!bFn.effectiveTotal && aFn.effectiveTotal) {
      items.push({
        severity: "info",
        kind: "STRENGTHENED",
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` gained effective #[total] guarantee`,
        after: "#[total]"
      });
    }
    if (bFn.effectiveNeverPanics && !aFn.effectiveNeverPanics) {
      items.push({
        severity: "high",
        kind: "GUARANTEE_DROPPED",
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` lost effective #[never_panics] guarantee`,
        before: "#[never_panics]",
        after: aFn.hasPartial ? "#[partial]" : "(removed)"
      });
    } else if (!bFn.effectiveNeverPanics && aFn.effectiveNeverPanics) {
      items.push({
        severity: "info",
        kind: "STRENGTHENED",
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` gained effective #[never_panics] guarantee`,
        after: "#[never_panics]"
      });
    }
    if (!bFn.hasPartial && aFn.hasPartial) {
      items.push({
        severity: "high",
        kind: "GUARANTEE_DROPPED",
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` added #[partial] (drops totality / panic-freedom)`,
        after: "#[partial]"
      });
    }
    if (!bFn.hasUnconfined && aFn.hasUnconfined) {
      items.push({
        severity: "high",
        kind: "GUARANTEE_DROPPED",
        file: filename,
        symbol: fnKey,
        line: aFn.line,
        message: `\`${fnKey}\` added #[unconfined] (relaxes exit bounds)`,
        after: "#[unconfined]"
      });
    }
    const buckets = /* @__PURE__ */ new Set([
      ...bFn.clauses.map(clauseBucketKey),
      ...aFn.clauses.map(clauseBucketKey)
    ]);
    for (const bucket of buckets) {
      const bList = bFn.clauses.filter((c) => clauseBucketKey(c) === bucket);
      const aList = aFn.clauses.filter((c) => clauseBucketKey(c) === bucket);
      const { removed, added } = subtractMultiset(bList, aList, (c) => normalizeClauseBody(c.body));
      const pairedCount = Math.min(removed.length, added.length);
      for (let i = 0; i < pairedCount; i++) {
        items.push({
          severity: "medium",
          kind: "CLAUSE_MODIFIED",
          file: filename,
          symbol: fnKey,
          line: added[i].startLine,
          message: `\`${fnKey}\` ${bucket} clause changed \u2014 needs human check (heuristic diff cannot prove equivalence)`,
          before: normalizeClauseBody(removed[i].body),
          after: normalizeClauseBody(added[i].body)
        });
      }
      if (removed.length > pairedCount) {
        for (let i = pairedCount; i < removed.length; i++) {
          const c = removed[i];
          if (isGuaranteeBucket(bucket)) {
            items.push({
              severity: "critical",
              kind: "ENSURES_REMOVED",
              file: filename,
              symbol: fnKey,
              line: aFn.line,
              message: `\`${fnKey}\` removed ${bucket} clause`,
              before: normalizeClauseBody(c.body)
            });
          } else if (isRequiresBucket(bucket)) {
            items.push({
              severity: "info",
              kind: "STRENGTHENED",
              file: filename,
              symbol: fnKey,
              line: aFn.line,
              message: `\`${fnKey}\` dropped ${bucket} precondition`,
              before: normalizeClauseBody(c.body)
            });
          } else {
            items.push({
              severity: "medium",
              kind: "CLAUSE_MODIFIED",
              file: filename,
              symbol: fnKey,
              line: aFn.line,
              message: `\`${fnKey}\` removed conditional ${bucket} clause \u2014 needs human check`,
              before: normalizeClauseBody(c.body)
            });
          }
        }
      }
      if (added.length > pairedCount) {
        for (let i = pairedCount; i < added.length; i++) {
          const c = added[i];
          if (isRequiresBucket(bucket)) {
            items.push({
              severity: "high",
              kind: "REQUIRES_ADDED",
              file: filename,
              symbol: fnKey,
              line: c.startLine,
              message: `\`${fnKey}\` added stricter ${bucket} precondition`,
              after: normalizeClauseBody(c.body)
            });
          } else if (isGuaranteeBucket(bucket)) {
            items.push({
              severity: "info",
              kind: "STRENGTHENED",
              file: filename,
              symbol: fnKey,
              line: c.startLine,
              message: `\`${fnKey}\` added ${bucket} guarantee`,
              after: normalizeClauseBody(c.body)
            });
          } else {
            items.push({
              severity: "medium",
              kind: "CLAUSE_MODIFIED",
              file: filename,
              symbol: fnKey,
              line: c.startLine,
              message: `\`${fnKey}\` added conditional ${bucket} clause \u2014 needs human check`,
              after: normalizeClauseBody(c.body)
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
    ...counts
  };
}
function buildDiffMarkdownReport(diff) {
  const lines = [
    `## rattle-lens Contract Diff (\`${diff.baseLabel}\` \u2192 \`${diff.headLabel}\`)`,
    "",
    `**Files Compared:** ${diff.files.length} \xB7 **Critical:** ${diff.critical} \xB7 **High:** ${diff.high} \xB7 **Medium:** ${diff.medium} \xB7 **Strengthened:** ${diff.strengthened}`,
    "",
    "> Heuristic diff checks contract text, guarantees, and threat-model findings \u2014 modified clauses always require human review because static comparison cannot prove semantic equivalence.",
    ""
  ];
  const allItems = diff.files.flatMap((f) => f.items);
  if (allItems.length === 0) {
    lines.push("No contract regressions or clause changes detected.");
    return lines.join("\n");
  }
  lines.push("| Severity | Kind | File | Line | Summary |");
  lines.push("| :--- | :--- | :--- | :--- | :--- |");
  for (const item of allItems) {
    const safeMsg = item.message.replace(/\|/g, "\\|");
    const lineRef = item.line ? `L${item.line}` : "\u2014";
    lines.push(
      `| **${item.severity.toUpperCase()}** | \`${item.kind}\` | \`${item.file}\` | \`${lineRef}\` | ${safeMsg} |`
    );
  }
  return lines.join("\n");
}
function buildDiffFixPrompt(diff) {
  const regressions = diff.files.flatMap((f) => f.items).filter((item) => item.severity !== "info");
  if (regressions.length === 0) {
    return [
      `rattle-lens contract diff (${diff.baseLabel} -> ${diff.headLabel}) found 0 regressions across ${diff.files.length} file(s).`,
      "",
      "Still verify with a real Rattle verdict build and inspect `NAME.verdict.axioms` before merging."
    ].join("\n");
  }
  const lines = [
    `Review and fix the Rattle contract regressions between \`${diff.baseLabel}\` and \`${diff.headLabel}\` flagged by \`rattle-lens\` v0.3.0.`,
    "",
    `Summary \u2014 Critical: ${diff.critical}, High: ${diff.high}, Medium: ${diff.medium}, Strengthened: ${diff.strengthened}.`,
    "",
    "### Hard Anti-Cheat Constraints (must obey)",
    "- Do NOT restore a green check by deleting `ensures`, dropping `#[total]`/`#[never_panics]`, or adding `#[partial]`/`#[unconfined]`.",
    "- Do NOT introduce `proved = False`, `unproved`, `rattle_join`, `extern` axioms, or `from_elem(..., !0)` / `out_of_memory()`.",
    "- For every `CLAUSE_MODIFIED` item, explicitly justify whether the new clause preserves or strengthens the original promise.",
    "",
    "### Contract Changes to Address"
  ];
  regressions.forEach((item, idx) => {
    const loc = item.line ? `${item.file}:L${item.line}` : item.file;
    lines.push(`${idx + 1}. **[${item.severity.toUpperCase()}] ${item.kind} (\`${loc}\`)** \u2014 ${item.message}`);
    if (item.before) lines.push(`   - Before: \`${item.before}\``);
    if (item.after) lines.push(`   - After: \`${item.after}\``);
  });
  return lines.join("\n");
}
function diffRepoFiles(pairs, baseLabel = "before", headLabel = "after") {
  const files = pairs.map((p) => diffParsedFiles(p.filename, p.beforeSource, p.afterSource));
  const critical = files.reduce((acc, f) => acc + f.critical, 0);
  const high = files.reduce((acc, f) => acc + f.high, 0);
  const medium = files.reduce((acc, f) => acc + f.medium, 0);
  const strengthened = files.reduce((acc, f) => acc + f.strengthened, 0);
  const base = {
    baseLabel,
    headLabel,
    files,
    critical,
    high,
    medium,
    strengthened,
    totalRegressions: critical + high + medium,
    markdown: "",
    fixPrompt: ""
  };
  base.markdown = buildDiffMarkdownReport(base);
  base.fixPrompt = buildDiffFixPrompt(base);
  return base;
}

// src/core/sarif.ts
function toSarifLevel(severity) {
  return severity === "critical" || severity === "high" ? "error" : "warning";
}
function toPosixPath(pathStr) {
  return pathStr.replace(/\\/g, "/").replace(/^\.\//, "");
}
var THREAT_DOC_BASE = "https://github.com/anthropics/rattle/blob/main/rattle/docs/";
function buildSarifReport(repo, version = "0.3.0") {
  const rules = RULE_CATALOG.map((r) => ({
    id: r.id,
    name: r.id,
    shortDescription: { text: r.title },
    fullDescription: { text: r.summary },
    helpUri: `${THREAT_DOC_BASE}${r.threatModelRef}`,
    defaultConfiguration: { level: toSarifLevel(r.defaultSeverity) }
  }));
  const results = [];
  for (const fileRes of repo.files) {
    const uri = toPosixPath(fileRes.file.filename);
    for (const f of fileRes.findings) {
      const startLine = Math.max(1, f.line);
      const endLine = Math.max(startLine, f.endLine);
      results.push({
        ruleId: f.ruleId,
        level: toSarifLevel(f.severity),
        message: { text: `${f.title}. ${f.remediation}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: { startLine, endLine }
            }
          }
        ]
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "rattle-lens",
            version,
            informationUri: "https://github.com/Aschere1/rattle-lens",
            rules
          }
        },
        results
      }
    ]
  };
}

// src/fs-scan.ts
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
var IGNORE_DIRS = /* @__PURE__ */ new Set([
  ".git",
  "node_modules",
  "target",
  "dist",
  "coverage",
  ".cache"
]);
function shouldIgnoreDir(name) {
  return IGNORE_DIRS.has(name) || name.startsWith("bazel-");
}
function isTargetFile(name) {
  const lower = name.toLowerCase();
  return lower.endsWith(".rt") || lower.endsWith(".rs") || lower.endsWith(".antt") || lower.endsWith(".bzl") || lower === "build" || lower === "build.bazel";
}
function collectFiles(targetPath, root, out) {
  const st = statSync(targetPath);
  if (st.isFile()) {
    const source = readFileSync(targetPath, "utf8");
    const rel = relative(root, targetPath) || targetPath.split("/").pop() || targetPath;
    out.push({ filename: rel, source });
    return;
  }
  if (st.isDirectory()) {
    const entries = readdirSync(targetPath, { withFileTypes: true }).sort(
      (a, b) => a.name.localeCompare(b.name)
    );
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!shouldIgnoreDir(entry.name)) {
          collectFiles(join(targetPath, entry.name), root, out);
        }
      } else if (entry.isFile() && isTargetFile(entry.name)) {
        const full = join(targetPath, entry.name);
        const rel = relative(root, full);
        out.push({ filename: rel, source: readFileSync(full, "utf8") });
      }
    }
  }
}

// src/mcp.ts
import { existsSync, statSync as statSync2 } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
var SERVER_NAME = "rattle-lens";
var SERVER_VERSION = "0.3.0";
var DEFAULT_PROTOCOL_VERSION = "2024-11-05";
var TOOL_DEFINITIONS = [
  {
    name: "audit_rattle_code",
    description: "Audit an in-memory Rattle (.rt, .rs), BUILD.bazel, or .antt source string against 12 threat-model rules (RT-001 to RT-012) and return metrics, Markdown report, and an anti-cheat AI fix prompt.",
    inputSchema: {
      type: "object",
      properties: {
        source: {
          type: "string",
          description: "Full source code text to audit."
        },
        filename: {
          type: "string",
          description: "Logical filename (used to detect .rt/.rs vs BUILD.bazel vs .antt rules). Defaults to snippet.rt."
        }
      },
      required: ["source"]
    }
  },
  {
    name: "audit_rattle_path",
    description: "Recursively audit a local Rattle file or repository directory and check whether findings meet a fail_on severity threshold.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "File or directory path on the local filesystem."
        },
        fail_on: {
          type: "string",
          enum: ["critical", "high", "medium", "none"],
          description: "Severity threshold for passed_threshold check. Defaults to high."
        }
      },
      required: ["path"]
    }
  },
  {
    name: "humanize_rattle_contracts",
    description: "Parse a Rattle source file and return plain-English translations of AnTT contract clauses, #![total]/#[never_panics] guarantees, ghost imports, and unsafe impl models.",
    inputSchema: {
      type: "object",
      properties: {
        source: {
          type: "string",
          description: "Rattle (.rt or .rs) source text."
        },
        filename: {
          type: "string",
          description: "Optional logical filename (defaults to snippet.rt)."
        }
      },
      required: ["source"]
    }
  },
  {
    name: "diff_rattle_contracts",
    description: "Compare before/after Rattle (.rt, .rs), BUILD.bazel, or .antt source text for contract regressions (deleted ensures, dropped #[total]/#[never_panics], stricter requires, new trust bypasses, or modified clauses needing human review).",
    inputSchema: {
      type: "object",
      properties: {
        before_source: {
          type: "string",
          description: "Baseline source code text."
        },
        after_source: {
          type: "string",
          description: "Updated source code text."
        },
        filename: {
          type: "string",
          description: "Optional logical filename (defaults to snippet.rt)."
        },
        fail_on: {
          type: "string",
          enum: ["critical", "high", "medium", "none"],
          description: "Severity threshold for passed_threshold check. Defaults to high."
        }
      },
      required: ["before_source", "after_source"]
    }
  }
];
function meetsThreshold(failOn, counts) {
  if (failOn === "none") return false;
  if (failOn === "critical") return counts.critical > 0;
  if (failOn === "high") return counts.critical > 0 || counts.high > 0;
  return counts.critical > 0 || counts.high > 0 || counts.medium > 0;
}
function writeMessage(payload) {
  process.stdout.write(`${JSON.stringify(payload)}
`);
}
function sendResult(id, result) {
  writeMessage({ jsonrpc: "2.0", id, result });
}
function sendError(id, code, message) {
  writeMessage({ jsonrpc: "2.0", id, error: { code, message } });
}
function textResult(text, isError = false) {
  return isError ? { content: [{ type: "text", text }], isError: true } : { content: [{ type: "text", text }] };
}
function handleToolCall(name, args) {
  if (name === "audit_rattle_code") {
    const source = args.source;
    if (typeof source !== "string") {
      return textResult('Invalid arguments: "source" must be a string.', true);
    }
    const filename = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim() : "snippet.rt";
    const result = auditFile(filename, source);
    const payload = {
      filename: result.file.filename,
      metrics: result.metrics,
      findings: result.findings,
      markdown: result.markdown,
      ai_fix_prompt: result.fixPrompt
    };
    return textResult(JSON.stringify(payload, null, 2));
  }
  if (name === "audit_rattle_path") {
    const rawPath = args.path;
    if (typeof rawPath !== "string" || !rawPath.trim()) {
      return textResult('Invalid arguments: "path" must be a non-empty string.', true);
    }
    const failOnRaw = args.fail_on;
    const failOn = failOnRaw === "critical" || failOnRaw === "high" || failOnRaw === "medium" || failOnRaw === "none" ? failOnRaw : "high";
    const absTarget = resolve(process.cwd(), rawPath.trim());
    if (!existsSync(absTarget)) {
      return textResult(`Path not found: ${rawPath}`, true);
    }
    const root = statSync2(absTarget).isDirectory() ? absTarget : resolve(absTarget, "..");
    const files = [];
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
      markdown: repo.markdown
    };
    return textResult(JSON.stringify(payload, null, 2));
  }
  if (name === "humanize_rattle_contracts") {
    const source = args.source;
    if (typeof source !== "string") {
      return textResult('Invalid arguments: "source" must be a string.', true);
    }
    const filename = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim() : "snippet.rt";
    const result = auditFile(filename, source);
    const lines = [
      `# Contracts in \`${result.file.filename}\``,
      ""
    ];
    if (result.file.ghostImports.length > 0) {
      lines.push("## Ghost Imports");
      for (const g of result.file.ghostImports) {
        lines.push(`- L${g.line}: \`${g.raw}\``);
      }
      lines.push("");
    }
    if (result.file.unsafeImpls.length > 0) {
      lines.push("## Unsafe Models / Trait Impls");
      for (const impl of result.file.unsafeImpls) {
        const target = impl.targetType ? ` for ${impl.targetType}` : "";
        lines.push(`- L${impl.line}: \`unsafe impl ${impl.traitName}${target}\``);
        for (const gf of impl.ghostFields) {
          lines.push(`  - ghost \`${gf.name}\` (L${gf.line}): \`${gf.body}\``);
        }
      }
      lines.push("");
    }
    lines.push(`## Functions (${result.contracts.length})`);
    if (result.contracts.length === 0) {
      lines.push("No Rattle function declarations parsed.");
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
        lines.push("");
      }
    }
    return textResult(lines.join("\n").trim());
  }
  if (name === "diff_rattle_contracts") {
    const beforeSource = args.before_source;
    const afterSource = args.after_source;
    if (typeof beforeSource !== "string" || typeof afterSource !== "string") {
      return textResult('Invalid arguments: "before_source" and "after_source" must be strings.', true);
    }
    const filename = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim() : "snippet.rt";
    const failOnRaw = args.fail_on;
    const failOn = failOnRaw === "critical" || failOnRaw === "high" || failOnRaw === "medium" || failOnRaw === "none" ? failOnRaw : "high";
    const diff = diffRepoFiles([{ filename, beforeSource, afterSource }], "before", "after");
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
      ai_fix_prompt: diff.fixPrompt
    };
    return textResult(JSON.stringify(payload, null, 2));
  }
  return textResult(`Unknown tool "${name}".`, true);
}
function handleMessage(msg) {
  const hasId = Object.prototype.hasOwnProperty.call(msg, "id");
  const id = hasId ? msg.id ?? null : null;
  const method = typeof msg.method === "string" ? msg.method : "";
  if (!hasId) {
    return;
  }
  if (method === "initialize") {
    const requestedVersion = typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : DEFAULT_PROTOCOL_VERSION;
    sendResult(id, {
      protocolVersion: requestedVersion,
      capabilities: { tools: {} },
      serverInfo: {
        name: SERVER_NAME,
        version: SERVER_VERSION
      }
    });
    return;
  }
  if (method === "ping") {
    sendResult(id, {});
    return;
  }
  if (method === "tools/list") {
    sendResult(id, { tools: TOOL_DEFINITIONS });
    return;
  }
  if (method === "tools/call") {
    const toolName = typeof msg.params?.name === "string" ? msg.params.name : "";
    const args = msg.params?.arguments && typeof msg.params.arguments === "object" ? msg.params.arguments : {};
    if (!toolName) {
      sendError(id, -32602, "Missing tool name in tools/call.");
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
function startMcpServer() {
  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity
  });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      sendError(null, -32700, "Parse error: invalid JSON.");
      return;
    }
    handleMessage(parsed);
  });
  rl.on("close", () => {
    process.exit(0);
  });
}

// src/cli.ts
var VERSION = "0.3.0";
function printHelp() {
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
function parseArgs(argv) {
  let target;
  let diffRef;
  let diffFiles;
  let format = "text";
  let failOn;
  let mcp = false;
  let hook = false;
  let help = false;
  let version = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--version" || arg === "-v") {
      version = true;
    } else if (arg === "--mcp") {
      mcp = true;
    } else if (arg === "--hook") {
      hook = true;
    } else if (arg === "--diff") {
      const val = argv[++i];
      if (!val || val.startsWith("-")) {
        throw new Error("Expected a git ref or range after --diff (e.g. main or HEAD~1..HEAD).");
      }
      diffRef = val;
    } else if (arg === "--diff-files") {
      const before = argv[++i];
      const after = argv[++i];
      if (!before || !after) {
        throw new Error("Expected two file paths after --diff-files <before> <after>.");
      }
      diffFiles = [before, after];
    } else if (arg === "--format") {
      const val = argv[++i];
      if (val !== "text" && val !== "json" && val !== "markdown" && val !== "prompt" && val !== "sarif") {
        throw new Error(`Invalid --format value "${val}". Expected text, json, markdown, prompt, or sarif.`);
      }
      format = val;
    } else if (arg === "--fail-on") {
      const val = argv[++i];
      if (val !== "critical" && val !== "high" && val !== "medium" && val !== "none") {
        throw new Error(`Invalid --fail-on value "${val}". Expected critical, high, medium, or none.`);
      }
      failOn = val;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}". Run with --help for usage.`);
    } else if (!target) {
      target = arg;
    } else {
      throw new Error(`Unexpected extra argument "${arg}". Pass one file or directory.`);
    }
  }
  return { target, diffRef, diffFiles, format, failOn, mcp, hook, help, version };
}
function shouldFail(failOn, counts) {
  if (failOn === "none") return false;
  if (failOn === "critical") return counts.critical > 0;
  if (failOn === "high") return counts.critical > 0 || counts.high > 0;
  return counts.critical > 0 || counts.high > 0 || counts.medium > 0;
}
function extractHookFilePath(payload) {
  if (!payload || typeof payload !== "object") return null;
  const obj = payload;
  const toolInput = obj.tool_input;
  if (toolInput && typeof toolInput === "object") {
    const ti = toolInput;
    if (typeof ti.file_path === "string" && ti.file_path.trim()) return ti.file_path.trim();
    if (typeof ti.path === "string" && ti.path.trim()) return ti.path.trim();
  }
  if (typeof obj.file_path === "string" && obj.file_path.trim()) return obj.file_path.trim();
  return null;
}
function runHook(failOn) {
  let raw = "";
  try {
    raw = readFileSync2(0, "utf8").trim();
  } catch {
    process.exitCode = 0;
    return;
  }
  if (!raw) {
    process.exitCode = 0;
    return;
  }
  let parsed;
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
  const absPath = resolve2(process.cwd(), filePath);
  if (!existsSync2(absPath)) {
    process.exitCode = 0;
    return;
  }
  let st;
  try {
    st = statSync3(absPath);
  } catch {
    process.exitCode = 0;
    return;
  }
  if (!st.isFile()) {
    process.exitCode = 0;
    return;
  }
  const source = readFileSync2(absPath, "utf8");
  const result = auditFile(filePath, source);
  if (!shouldFail(failOn, result.metrics)) {
    process.exitCode = 0;
    return;
  }
  process.stderr.write(
    `[rattle-lens hook blocked] ${filePath} failed "${failOn}" threshold (Score ${result.metrics.score}/100, Grade ${result.metrics.grade}).

${result.fixPrompt}
`
  );
  process.exitCode = 2;
}
function gitShowFile(repoRoot, ref, relPath) {
  try {
    return execFileSync("git", ["show", `${ref}:${relPath}`], {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 16 * 1024 * 1024
    });
  } catch {
    return null;
  }
}
function readWorkingFile(repoRoot, relPath) {
  const full = resolve2(repoRoot, relPath);
  if (!existsSync2(full)) return null;
  try {
    const st = lstatSync(full);
    if (st.isSymbolicLink()) {
      const targetRel = readlinkSync(full);
      const targetAbs = resolve2(dirname(full), targetRel);
      if (existsSync2(targetAbs) && statSync3(targetAbs).isFile()) {
        return readFileSync2(targetAbs, "utf8");
      }
      return null;
    }
    return st.isFile() ? readFileSync2(full, "utf8") : null;
  } catch {
    return null;
  }
}
function collectGitDiffPairs(diffRef) {
  const repoRoot = execFileSync("git", ["rev-parse", "--show-toplevel"], {
    encoding: "utf8"
  }).trim();
  const rangeMatch = diffRef.match(/^([^.]+)\.\.(.+)$/);
  const baseRef = rangeMatch ? rangeMatch[1] : diffRef;
  const headRef = rangeMatch ? rangeMatch[2] : null;
  const diffArgs = headRef ? ["diff", "--name-status", "-z", baseRef, headRef] : ["diff", "--name-status", "-z", baseRef];
  const rawDiff = execFileSync("git", diffArgs, {
    cwd: repoRoot,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024
  });
  const tokens = rawDiff.split("\0").filter((t) => t.length > 0);
  const changedPaths = /* @__PURE__ */ new Set();
  const pathMeta = /* @__PURE__ */ new Map();
  let i = 0;
  while (i < tokens.length) {
    const status = tokens[i++];
    const code = status[0];
    if (code === "R" || code === "C") {
      const oldPath = tokens[i++];
      const newPath = tokens[i++];
      if (newPath) {
        changedPaths.add(newPath);
        pathMeta.set(newPath, { beforePath: code === "R" ? oldPath : null, afterPath: newPath });
      }
    } else {
      const p = tokens[i++];
      if (p) {
        changedPaths.add(p);
        pathMeta.set(p, {
          beforePath: code === "A" ? null : p,
          afterPath: code === "D" ? null : p
        });
      }
    }
  }
  const symlinksRaw = execFileSync("git", ["ls-files", "-s", "-z"], {
    cwd: repoRoot,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024
  });
  for (const entry of symlinksRaw.split("\0")) {
    if (!entry.startsWith("120000 ")) continue;
    const tab = entry.indexOf("	");
    if (tab === -1) continue;
    const linkPath = entry.slice(tab + 1);
    if (!isTargetFile(basename(linkPath))) continue;
    if (changedPaths.has(linkPath)) continue;
    const targetRaw = headRef ? gitShowFile(repoRoot, headRef, linkPath)?.trim() ?? null : (() => {
      try {
        const full = resolve2(repoRoot, linkPath);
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
  const pairs = [];
  for (const relPath of [...changedPaths].sort()) {
    if (!isTargetFile(basename(relPath))) continue;
    const meta = pathMeta.get(relPath);
    const beforeSource = meta.beforePath ? gitShowFile(repoRoot, baseRef, meta.beforePath) : null;
    const afterSource = meta.afterPath ? headRef ? gitShowFile(repoRoot, headRef, meta.afterPath) : readWorkingFile(repoRoot, meta.afterPath) : null;
    pairs.push({ filename: relPath, beforeSource, afterSource });
  }
  return {
    baseLabel: baseRef,
    headLabel: headRef ?? "working tree",
    pairs
  };
}
function outputDiff(diff, format, failOn) {
  if (format === "sarif") {
    throw new Error("--format sarif is only supported for full audits, not --diff/--diff-files.");
  }
  if (format === "json") {
    console.log(JSON.stringify(diff, null, 2));
  } else if (format === "markdown") {
    console.log(diff.markdown);
  } else if (format === "prompt") {
    console.log(diff.fixPrompt);
  } else {
    console.log(
      `rattle-lens v${VERSION} diff (${diff.baseLabel} -> ${diff.headLabel}) \u2014 ${diff.files.length} file(s) | Critical: ${diff.critical}, High: ${diff.high}, Medium: ${diff.medium}, Strengthened: ${diff.strengthened}`
    );
    for (const f of diff.files) {
      if (f.items.length === 0) {
        console.log(`
${f.filename} (${f.status}) \u2014 no contract changes`);
        continue;
      }
      console.log(`
${f.filename} (${f.status})`);
      for (const item of f.items) {
        const loc = item.line ? ` L${item.line}` : "";
        console.log(`  [${item.severity.toUpperCase()}] ${item.kind}${loc}: ${item.message}`);
      }
    }
    console.log(
      "\nNote: Heuristic diff checks contract text/guarantees/findings; semantic equivalence requires human review and Rattle verdict."
    );
  }
  if (shouldFail(failOn, diff)) {
    process.exitCode = 1;
  }
}
function main() {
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
      runHook(opts.failOn ?? "high");
      return;
    }
    if (opts.diffFiles) {
      const [beforePath, afterPath] = opts.diffFiles;
      const beforeSource = readFileSync2(resolve2(process.cwd(), beforePath), "utf8");
      const afterSource = readFileSync2(resolve2(process.cwd(), afterPath), "utf8");
      const diff = diffRepoFiles(
        [{ filename: basename(afterPath), beforeSource, afterSource }],
        beforePath,
        afterPath
      );
      outputDiff(diff, opts.format, opts.failOn ?? "none");
      return;
    }
    if (opts.diffRef) {
      const { baseLabel, headLabel, pairs } = collectGitDiffPairs(opts.diffRef);
      const diff = diffRepoFiles(pairs, baseLabel, headLabel);
      outputDiff(diff, opts.format, opts.failOn ?? "none");
      return;
    }
    if (!opts.target) {
      printHelp();
      process.exitCode = 1;
      return;
    }
    const failOn = opts.failOn ?? "none";
    const absTarget = resolve2(process.cwd(), opts.target);
    const root = statSync3(absTarget).isDirectory() ? absTarget : resolve2(absTarget, "..");
    const files = [];
    collectFiles(absTarget, root, files);
    if (files.length === 0) {
      console.error(`No .rt, .rs, .antt, or BUILD.bazel files found under ${opts.target}`);
      process.exitCode = 1;
      return;
    }
    const result = auditFiles(files);
    if (opts.format === "json") {
      console.log(JSON.stringify(result, null, 2));
    } else if (opts.format === "sarif") {
      console.log(JSON.stringify(buildSarifReport(result, VERSION), null, 2));
    } else if (opts.format === "markdown") {
      console.log(result.markdown);
    } else if (opts.format === "prompt") {
      if (result.files.length === 1) {
        console.log(result.files[0].fixPrompt);
      } else {
        const blocks = result.files.filter((f) => f.findings.length > 0).map((f) => f.fixPrompt);
        if (blocks.length === 0) {
          console.log(
            `rattle-lens static audit passed across ${result.files.length} file(s) (Score ${result.score}/100, Grade ${result.grade}, 0 findings). Still verify with a real Rattle verdict and inspect NAME.verdict.axioms.`
          );
        } else {
          console.log(blocks.join("\n\n---\n\n"));
        }
      }
    } else {
      console.log(
        `rattle-lens v${VERSION} \u2014 ${result.files.length} file(s) scanned | Score ${result.score}/100 (Grade ${result.grade}) | Critical: ${result.critical}, High: ${result.high}, Medium: ${result.medium}`
      );
      for (const fileRes of result.files) {
        if (fileRes.findings.length === 0) {
          console.log(`
${fileRes.file.filename} \u2014 clean (${fileRes.metrics.score}/100 Grade ${fileRes.metrics.grade})`);
          continue;
        }
        console.log(`
${fileRes.file.filename} (${fileRes.metrics.score}/100 Grade ${fileRes.metrics.grade})`);
        for (const f of fileRes.findings) {
          console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} L${f.line}: ${f.title}`);
        }
      }
      console.log("\nNote: Static audit based on anthropics/rattle threat model docs (not an AnTT proof check).");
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
