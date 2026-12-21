import type {
  ClauseKind,
  ContractClause,
  FileKind,
  GhostImport,
  ParsedFile,
  ParsedFunction,
  ParsedParam,
  UnsafeBlock,
  UnsafeImpl,
} from './types';

export function detectFileKind(filename: string): FileKind {
  const lower = filename.toLowerCase();
  const base = lower.split('/').pop() ?? lower;
  if (base === 'build' || base === 'build.bazel' || base.endsWith('.bzl')) {
    return 'bazel';
  }
  if (base.endsWith('.antt')) {
    return 'antt';
  }
  return 'rattle';
}

/**
 * Strip comments and string literals while keeping exact line/column offsets
 * (newlines are preserved; replaced characters become spaces).
 */
export function stripRustCommentsAndStrings(source: string): string {
  const out: string[] = [];
  let i = 0;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    // Line comment
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < n && source[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    // Block comment (nested Rust-style)
    if (ch === '/' && next === '*') {
      let depth = 1;
      out.push(' ', ' ');
      i += 2;
      while (i < n && depth > 0) {
        if (source[i] === '/' && source[i + 1] === '*') {
          depth++;
          out.push(' ', ' ');
          i += 2;
        } else if (source[i] === '*' && source[i + 1] === '/') {
          depth--;
          out.push(' ', ' ');
          i += 2;
        } else {
          out.push(source[i] === '\n' ? '\n' : ' ');
          i++;
        }
      }
      continue;
    }

    // Raw string r#"..."#
    if (ch === 'r' && (next === '"' || next === '#')) {
      let hashes = 0;
      let j = i + 1;
      while (j < n && source[j] === '#') {
        hashes++;
        j++;
      }
      if (source[j] === '"') {
        out.push(' '); // r
        for (let k = 0; k < hashes; k++) out.push(' ');
        out.push('"');
        i = j + 1;
        while (i < n) {
          if (source[i] === '"') {
            let matched = true;
            for (let k = 1; k <= hashes; k++) {
              if (source[i + k] !== '#') {
                matched = false;
                break;
              }
            }
            if (matched) {
              out.push('"');
              for (let k = 0; k < hashes; k++) out.push(' ');
              i += hashes + 1;
              break;
            }
          }
          out.push(source[i] === '\n' ? '\n' : ' ');
          i++;
        }
        continue;
      }
    }

    // Regular string literal "..."
    if (ch === '"') {
      out.push('"');
      i++;
      while (i < n) {
        if (source[i] === '\\' && i + 1 < n) {
          out.push(' ', source[i + 1] === '\n' ? '\n' : ' ');
          i += 2;
          continue;
        }
        if (source[i] === '"') {
          out.push('"');
          i++;
          break;
        }
        out.push(source[i] === '\n' ? '\n' : ' ');
        i++;
      }
      continue;
    }

    // Character literal 'a' or '\n' (avoid confusing with lifetimes 'a)
    if (ch === "'") {
      if (next === '\\') {
        const end = source.indexOf("'", i + 2);
        if (end !== -1 && end - i <= 8) {
          out.push("'");
          for (let k = i + 1; k < end; k++) out.push(' ');
          out.push("'");
          i = end + 1;
          continue;
        }
      } else if (i + 2 < n && source[i + 2] === "'") {
        out.push("'", ' ', "'");
        i += 3;
        continue;
      }
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

/**
 * Strip AnTT line comments (`-- ...`) and double-quoted strings while keeping
 * exact line/column offsets (newlines are preserved; replaced chars become spaces).
 */
export function stripAnttCommentsAndStrings(source: string): string {
  const out: string[] = [];
  let i = 0;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    if (ch === '-' && next === '-') {
      out.push(' ', ' ');
      i += 2;
      while (i < n && source[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    if (ch === '"') {
      out.push('"');
      i++;
      while (i < n) {
        if (source[i] === '\\' && i + 1 < n) {
          out.push(' ', source[i + 1] === '\n' ? '\n' : ' ');
          i += 2;
          continue;
        }
        if (source[i] === '"') {
          out.push('"');
          i++;
          break;
        }
        out.push(source[i] === '\n' ? '\n' : ' ');
        i++;
      }
      continue;
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

function buildLineStarts(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source[i] === '\n') starts.push(i + 1);
  }
  return starts;
}

function offsetToLine(offset: number, lineStarts: number[]): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, hi + 1);
}

function findMatchingBrace(text: string, openIdx: number): number {
  if (text[openIdx] !== '{') return -1;
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findMatchingParen(text: string, openIdx: number): number {
  if (text[openIdx] !== '(') return -1;
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function skipWs(text: string, idx: number): number {
  let i = idx;
  while (i < text.length && /\s/.test(text[i])) i++;
  return i;
}

function parseParams(paramStr: string): ParsedParam[] {
  const trimmed = paramStr.trim();
  if (!trimmed) return [];
  const params: ParsedParam[] = [];
  let depth = 0;
  let current = '';
  const chunks: string[] = [];

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '<' || ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === '>' || ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      if (current.trim()) chunks.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) chunks.push(current.trim());

  for (const chunk of chunks) {
    if (/^(&\s*('[\w]+\s+)?(mut\s+)?self|mut\s+self|self)$/.test(chunk)) {
      params.push({ name: 'self', type: chunk });
      continue;
    }
    const colon = chunk.indexOf(':');
    if (colon !== -1) {
      const name = chunk.slice(0, colon).replace(/^mut\s+/, '').trim();
      const type = chunk.slice(colon + 1).trim();
      params.push({ name, type });
    } else {
      params.push({ name: chunk, type: '' });
    }
  }
  return params;
}

function parseAttributesBefore(
  rawLines: string[],
  fnLine: number
): { attrs: string[]; rawAttrs: string[] } {
  const attrs: string[] = [];
  const rawAttrs: string[] = [];
  let idx = fnLine - 2; // 0-based line above fnLine

  while (idx >= 0) {
    const trimmed = rawLines[idx].trim();
    if (!trimmed || trimmed.startsWith('///') || trimmed.startsWith('//')) {
      idx--;
      continue;
    }
    const attrMatches = [...trimmed.matchAll(/#\[([^\]]+)\]/g)];
    if (attrMatches.length > 0 && trimmed.replace(/#\[[^\]]+\]/g, '').trim() === '') {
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

const CLAUSE_RE = /^(requires|ensures|always|total_if|panics_only_if|ensures_panic|limited_to)(\*)?(?=\s|\{)/;

function parseClausesFromIndex(
  cleaned: string,
  original: string,
  startIdx: number,
  lineStarts: number[]
): { clauses: ContractClause[]; nextIdx: number } {
  const clauses: ContractClause[] = [];
  let i = skipWs(cleaned, startIdx);

  while (i < cleaned.length) {
    const slice = cleaned.slice(i);
    const m = slice.match(CLAUSE_RE);
    if (!m) break;

    const kind = m[1] as ClauseKind;
    const isStarred = m[2] === '*';
    const clauseStart = i;
    i = skipWs(cleaned, i + m[0].length);

    let label: string | undefined;
    let isIo = false;

    // Optional label and/or `io` keyword before `{`
    while (i < cleaned.length && cleaned[i] !== '{' && cleaned[i] !== ';') {
      const tokenMatch = cleaned.slice(i).match(/^([a-zA-Z_][\w-]*)/);
      if (!tokenMatch) break;
      const tok = tokenMatch[1];
      if (tok === 'io') {
        isIo = true;
      } else if (!label) {
        label = tok;
      }
      i = skipWs(cleaned, i + tok.length);
    }

    if (cleaned[i] !== '{') {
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
      raw,
    });

    i = skipWs(cleaned, closeIdx + 1);
  }

  return { clauses, nextIdx: i };
}

function parseGhostImports(
  cleaned: string,
  original: string,
  lineStarts: number[]
): GhostImport[] {
  const results: GhostImport[] = [];
  const re = /\bghost\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cleaned)) !== null) {
    const openIdx = cleaned.indexOf('{', m.index);
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;
    const raw = original.slice(m.index, closeIdx + 1).trim();
    const inner = original.slice(openIdx + 1, closeIdx).trim();
    results.push({
      line: offsetToLine(m.index, lineStarts),
      endLine: offsetToLine(closeIdx, lineStarts),
      raw,
      specRef: inner.replace(/\s+/g, ' '),
    });
    re.lastIndex = closeIdx + 1;
  }
  return results;
}

function parseExternBlocks(
  cleaned: string,
  original: string,
  lineStarts: number[]
): Array<{ startLine: number; endLine: number; abi?: string; raw: string; startOffset: number; endOffset: number }> {
  const blocks: Array<{
    startLine: number;
    endLine: number;
    abi?: string;
    raw: string;
    startOffset: number;
    endOffset: number;
  }> = [];

  const re = /\b(?:unsafe\s+)?extern\b(?:\s+"[^"]*"|\s+[ ]+)?\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cleaned)) !== null) {
    const openIdx = cleaned.indexOf('{', m.index);
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;
    const headerRaw = original.slice(m.index, openIdx).trim();
    const abiMatch = headerRaw.match(/"([^"]+)"/);
    const abi = abiMatch?.[1];
    // `extern "Rattle"` is the Rattle ABI itself, not an unchecked foreign FFI block.
    if (abi?.toLowerCase() === 'rattle') {
      re.lastIndex = closeIdx + 1;
      continue;
    }
    blocks.push({
      startLine: offsetToLine(m.index, lineStarts),
      endLine: offsetToLine(closeIdx, lineStarts),
      abi,
      raw: original.slice(m.index, closeIdx + 1),
      startOffset: m.index,
      endOffset: closeIdx,
    });
    re.lastIndex = closeIdx + 1;
  }
  return blocks;
}

function parseUnsafeImpls(
  cleaned: string,
  original: string,
  lineStarts: number[]
): Array<UnsafeImpl & { startOffset: number; endOffset: number }> {
  const impls: Array<UnsafeImpl & { startOffset: number; endOffset: number }> = [];
  const re = /\bunsafe\s+impl\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cleaned)) !== null) {
    const openIdx = cleaned.indexOf('{', m.index);
    if (openIdx === -1) continue;
    const header = original.slice(m.index, openIdx).replace(/\s+/g, ' ').trim();
    // Skip if semicolon appears before `{`
    if (header.includes(';')) continue;
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;

    const forMatch = header.match(/unsafe\s+impl(?:<[^>]*>)?\s+([\w:<>]+)\s+for\s+(.+?)(?:\s+where\b.*)?$/);
    const traitName = forMatch ? forMatch[1].trim() : header.replace(/^unsafe\s+impl\s+/, '').trim();
    const targetType = forMatch ? forMatch[2].trim() : '';

    const bodyRaw = original.slice(openIdx + 1, closeIdx);
    const bodyClean = cleaned.slice(openIdx + 1, closeIdx);
    const ghostFields: Array<{ name: string; line: number; body: string }> = [];
    const ghostRe = /\bghost\s+([a-zA-Z_][\w-]*)\s*=\s*\{/g;
    let gm: RegExpExecArray | null;
    while ((gm = ghostRe.exec(bodyClean)) !== null) {
      const gOpen = bodyClean.indexOf('{', gm.index);
      const gClose = findMatchingBrace(bodyClean, gOpen);
      if (gClose === -1) continue;
      ghostFields.push({
        name: gm[1],
        line: offsetToLine(openIdx + 1 + gm.index, lineStarts),
        body: bodyRaw.slice(gOpen + 1, gClose).trim(),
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
      endOffset: closeIdx,
    });
    re.lastIndex = openIdx + 1;
  }
  return impls;
}

function stripBalancedAngles(text: string): string {
  let out = '';
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '<') {
      depth++;
    } else if (ch === '>') {
      depth = Math.max(0, depth - 1);
    } else if (depth === 0) {
      out += ch;
    }
  }
  return out;
}

interface ContainerScope {
  label: string;
  startOffset: number;
  endOffset: number;
}

function parseContainerScopes(cleaned: string, original: string): ContainerScope[] {
  const scopes: ContainerScope[] = [];
  const re = /(?:^|[^\w])(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(impl|trait|mod)\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cleaned)) !== null) {
    const kw = m[1];
    const kwOffset = m.index + m[0].lastIndexOf(kw);
    const openIdx = cleaned.indexOf('{', kwOffset);
    if (openIdx === -1) continue;
    const headerClean = cleaned.slice(kwOffset, openIdx);
    // Reject declarations ending in `;` or assignment expressions like `let x = ...`
    if (headerClean.includes(';') || headerClean.includes('=')) continue;
    const closeIdx = findMatchingBrace(cleaned, openIdx);
    if (closeIdx === -1) continue;

    const headerRaw = original.slice(kwOffset, openIdx).replace(/\s+/g, ' ').trim();
    let label = '';
    if (kw === 'mod') {
      const modMatch = headerRaw.match(/^mod\s+([a-zA-Z_][\w]*)$/);
      if (!modMatch) continue;
      label = modMatch[1];
    } else if (kw === 'trait') {
      const traitMatch = headerRaw.match(/^trait\s+([a-zA-Z_][\w]*)/);
      if (!traitMatch) continue;
      label = traitMatch[1];
    } else {
      // impl<...> [Trait for] Type [where ...]
      const body = stripBalancedAngles(headerRaw.replace(/^impl\b/, ''))
        .replace(/\s+where\b.*$/, '')
        .replace(/\s+/g, ' ')
        .trim();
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

function parseUnsafeBlocks(
  cleaned: string,
  original: string,
  lineStarts: number[]
): UnsafeBlock[] {
  const blocks: UnsafeBlock[] = [];
  const re = /\bunsafe\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cleaned)) !== null) {
    const line = offsetToLine(m.index, lineStarts);
    const closeIdx = findMatchingBrace(cleaned, cleaned.indexOf('{', m.index));
    const end = closeIdx !== -1 ? closeIdx + 1 : Math.min(original.length, m.index + 80);
    const snippet = original.slice(m.index, end).replace(/\s+/g, ' ').trim().slice(0, 120);
    blocks.push({ line, snippet });
  }
  return blocks;
}

export function parseSource(filename: string, source: string): ParsedFile {
  const kind = detectFileKind(filename);
  const lines = source.split(/\r?\n/);

  if (kind !== 'rattle') {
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
      functions: [],
    };
  }

  const cleaned = stripRustCommentsAndStrings(source);
  const lineStarts = buildLineStarts(source);

  // Crate inner attributes #![...]
  const crateAttributes: ParsedFile['crateAttributes'] = [];
  const innerAttrRe = /#!\[([^\]]+)\]/g;
  let am: RegExpExecArray | null;
  while ((am = innerAttrRe.exec(cleaned)) !== null) {
    const rawAttr = source.slice(am.index, am.index + am[0].length);
    const inner = source.slice(am.index + 3, am.index + am[0].length - 1).trim();
    const argMatch = inner.match(/^([a-zA-Z_][\w]*)\s*(?:\(([^)]*)\))?$/);
    crateAttributes.push({
      name: argMatch ? argMatch[1] : inner,
      arg: argMatch?.[2]?.trim(),
      line: offsetToLine(am.index, lineStarts),
      raw: rawAttr,
    });
  }

  const hasCrateTotal = crateAttributes.some((a) => a.name === 'total');
  const hasCrateNeverPanics = crateAttributes.some((a) => a.name === 'never_panics');
  const hasDialectRust = crateAttributes.some(
    (a) => a.name === 'dialect' && (a.arg ?? '').trim() === 'Rust'
  );

  const ghostImports = parseGhostImports(cleaned, source, lineStarts);
  const externBlocksWithOffsets = parseExternBlocks(cleaned, source, lineStarts);
  const unsafeImplsWithOffsets = parseUnsafeImpls(cleaned, source, lineStarts);
  const unsafeBlocks = parseUnsafeBlocks(cleaned, source, lineStarts);
  const containerScopes = parseContainerScopes(cleaned, source);

  // Function declarations
  const functions: ParsedFunction[] = [];
  const fnRe =
    /(?:^|[^\w])((?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern(?:\s+"[^"]*")?\s+)?fn\s+([a-zA-Z_][\w]*))/g;

  let fm: RegExpExecArray | null;
  while ((fm = fnRe.exec(cleaned)) !== null) {
    const matchStr = fm[1];
    const fnStartOffset = fm.index + fm[0].indexOf(matchStr);
    const name = fm[2];
    const fnLine = offsetToLine(fnStartOffset, lineStarts);

    // Move past `fn <name>`
    let idx = fnStartOffset + matchStr.length;
    idx = skipWs(cleaned, idx);

    // Optional generics `<...>`
    let genericBounds = '';
    if (cleaned[idx] === '<') {
      let depth = 0;
      const gStart = idx;
      while (idx < cleaned.length) {
        if (cleaned[idx] === '<') depth++;
        else if (cleaned[idx] === '>') {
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

    if (cleaned[idx] !== '(') continue;
    const parenClose = findMatchingParen(cleaned, idx);
    if (parenClose === -1) continue;
    const paramRaw = source.slice(idx + 1, parenClose);
    const params = parseParams(paramRaw);
    idx = skipWs(cleaned, parenClose + 1);

    // Return type `-> ...`
    let returnType = '()';
    if (cleaned.startsWith('->', idx)) {
      const retStart = idx + 2;
      let cursor = skipWs(cleaned, retStart);
      let angle = 0;
      let paren = 0;
      let bracket = 0;
      while (cursor < cleaned.length) {
        const ch = cleaned[cursor];
        if (ch === '<') angle++;
        else if (ch === '>') angle = Math.max(0, angle - 1);
        else if (ch === '(') paren++;
        else if (ch === ')') paren = Math.max(0, paren - 1);
        else if (ch === '[') bracket++;
        else if (ch === ']') bracket = Math.max(0, bracket - 1);
        else if (angle === 0 && paren === 0 && bracket === 0) {
          if (ch === '{' || ch === ';') break;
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

    // Optional `where ...` clause before contracts or body
    if (/^where\b/.test(cleaned.slice(idx))) {
      let cursor = idx + 5;
      while (cursor < cleaned.length) {
        const ch = cleaned[cursor];
        if (ch === '{' || ch === ';') break;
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

    // Parse Rattle contract clauses
    const { clauses, nextIdx } = parseClausesFromIndex(cleaned, source, idx, lineStarts);
    const afterClauses = skipWs(cleaned, nextIdx);

    let bodyStartLine: number | undefined;
    let bodyEndLine: number | undefined;
    let bodyRaw = '';
    let inTraitDecl = false;

    if (cleaned[afterClauses] === '{') {
      const bodyClose = findMatchingBrace(cleaned, afterClauses);
      bodyStartLine = offsetToLine(afterClauses, lineStarts);
      if (bodyClose !== -1) {
        bodyEndLine = offsetToLine(bodyClose, lineStarts);
        bodyRaw = source.slice(afterClauses, bodyClose + 1);
      } else {
        bodyEndLine = lines.length;
        bodyRaw = source.slice(afterClauses);
      }
    } else if (cleaned[afterClauses] === ';') {
      inTraitDecl = true;
    }

    const { attrs } = parseAttributesBefore(lines, fnLine);
    const inExternBlock = externBlocksWithOffsets.some(
      (blk) => fnStartOffset > blk.startOffset && fnStartOffset < blk.endOffset
    );

    const hasTotalAttr = attrs.some((a) => a === 'total');
    const hasNeverPanicsAttr = attrs.some((a) => a === 'never_panics');
    const hasPartial = attrs.some((a) => a === 'partial');
    const hasUnconfined = attrs.some((a) => a === 'unconfined');

    const isConst = /\bconst\s+/.test(matchStr);
    const isAsync = /\basync\s+/.test(matchStr);
    const isUnsafe = /\bunsafe\s+/.test(matchStr);
    const isExtern = /\bextern\b/.test(matchStr);
    const visMatch = matchStr.match(/^(pub(?:\([^)]*\))?)/);

    const effectiveTotal = (hasCrateTotal || hasTotalAttr) && !hasPartial;
    const effectiveNeverPanics = (hasCrateNeverPanics || hasNeverPanicsAttr) && !hasPartial;
    const hasAlwaysIo = clauses.some((c) => c.kind === 'always' && c.isIo);

    const enclosing = containerScopes
      .filter((s) => fnStartOffset > s.startOffset && fnStartOffset < s.endOffset)
      .map((s) => s.label);
    const container = enclosing.length > 0 ? enclosing.join('::') : undefined;
    const qualifiedName = container ? `${container}::${name}` : name;

    functions.push({
      name,
      container,
      qualifiedName,
      line: fnLine,
      signatureLineEnd,
      bodyStartLine,
      bodyEndLine,
      visibility: visMatch ? visMatch[1] : 'private',
      isConst,
      isAsync,
      isUnsafe,
      isExtern,
      isMain: name === 'main',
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
      genericBounds,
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
    functions,
  };
}
