import type { ContractClause, HumanizedClause, HumanizedFunction, ParsedFunction } from './types';

const CLAUSE_PREFIX: Record<ContractClause['kind'], string> = {
  requires: 'Caller must ensure',
  ensures: 'Guarantees on return',
  always: 'Must hold across every IO step',
  total_if: 'Always terminates if',
  panics_only_if: 'May panic only if',
  ensures_panic: 'Guaranteed to panic if',
  limited_to: 'Restricts execution to',
};

function cleanSpaces(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

function splitTopLevel(expr: string, sep: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === '(' || ch === '{' || ch === '[') depth++;
    else if (ch === ')' || ch === '}' || ch === ']') depth = Math.max(0, depth - 1);

    if (depth === 0 && expr.startsWith(sep, i)) {
      parts.push(current.trim());
      current = '';
      i += sep.length - 1;
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function translateAtom(input: string): string {
  let s = cleanSpaces(input);

  // Strip redundant enclosing parens carefully
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < s.length - 1; i++) {
      if (s[i] === '(') depth++;
      else if (s[i] === ')') depth--;
      if (depth === 0) {
        wrapsWhole = false;
        break;
      }
    }
    if (wrapsWhole) s = s.slice(1, -1).trim();
    else break;
  }

  // Handle universal-style binder: (last : T) → P
  s = s.replace(
    /\(([a-zA-Z_][\w-]*)\s*:\s*([^)]+)\)\s*→\s*/g,
    'for any $1 of type $2, '
  );

  // Handle lambda: λ x. body
  s = s.replace(/λ\s*([a-zA-Z_][\w-]*)\s*\.\s*/g, 'for each element $1, ');

  // Common AnTT stdlib / Rattle spec patterns
  s = s.replace(/specs\.All\s+([^\s]+)\s+/g, 'all items in $1 satisfy: ');
  s = s.replace(/specs\.Any\s+([^\s]+)\s+/g, 'some item in $1 satisfies: ');
  s = s.replace(/specs\.IsAt\s+([^\s]+)\s+([^\s]+)\s+([^\s]+)/g, '$3 is the element at index $2 of $1');
  s = s.replace(/specs\.set\s+([^\s]+)\s+([^\s]+)\s+([^\s]+)/g, '$1 with index $2 replaced by $3');
  s = s.replace(/Prints\s+([^\s]+)\s+\(([^)]+)\)/g, 'the compiled program prints ($2) from bytes $1');
  s = s.replace(/length\s+self\.now/g, 'the current length of self');
  s = s.replace(/length\s+self\.old/g, 'the length of self before the call');
  s = s.replace(/length\s+self\.new/g, 'the length of self after the call');
  s = s.replace(/record\s*\{\s*now\s*=\s*([^}]+)\s*\}/g, 'state $1');
  s = s.replace(/this-call/g, 'this call');

  // Field time suffixes
  s = s.replace(/\b([a-zA-Z_][\w]*)\.old\b/g, '$1 (before call)');
  s = s.replace(/\b([a-zA-Z_][\w]*)\.new\b/g, '$1 (after call)');
  s = s.replace(/\b([a-zA-Z_][\w]*)\.now\b/g, '$1 (current value)');

  // Operators
  s = s.replace(/\s*\+\+\s*/g, ' appended with ');
  s = s.replace(/\s*≡\s*/g, ' equals ');
  s = s.replace(/\s*≠\s*/g, ' does not equal ');
  s = s.replace(/\s*≤\s*/g, ' is at most ');
  s = s.replace(/\s*≥\s*/g, ' is at least ');
  s = s.replace(/\s*<\s*/g, ' is less than ');
  s = s.replace(/\s*>\s*/g, ' is greater than ');
  s = s.replace(/\[\]/g, 'an empty list');
  s = s.replace(/\[\s*([^\]]+)\s*\]/g, 'single-item list [$1]');
  s = s.replace(/×/g, ' AND ');
  s = s.replace(/→/g, ' implies ');
  s = s.replace(/⊥/g, 'contradiction (false)');
  s = s.replace(/\btwin\.([a-zA-Z_][\w]*)/g, 'spec model $1');

  // Clean up duplicate spaces / punctuation
  return cleanSpaces(s).replace(/,\s+implies/g, ',');
}

export function humanizeClause(clause: ContractClause): HumanizedClause {
  const tags: string[] = [clause.kind];
  if (clause.label) tags.push(`label:${clause.label}`);
  if (clause.isIo) tags.push('io');
  if (clause.isStarred) tags.push('starred');

  const body = cleanSpaces(clause.body);
  if (!body) {
    return {
      clause,
      plainEnglish: `${CLAUSE_PREFIX[clause.kind]}: (empty clause).`,
      tags,
    };
  }

  let translated: string;
  const impliesParts = splitTopLevel(body, '→');
  if (impliesParts.length === 2) {
    const cond = translateAtom(impliesParts[0]);
    const consParts = splitTopLevel(impliesParts[1], '×');
    const cons = consParts.map(translateAtom).join('; and ');
    translated = `if ${cond}, then ${cons}`;
  } else {
    const andParts = splitTopLevel(body, '×');
    if (andParts.length > 1) {
      translated = andParts.map(translateAtom).join('; and ');
    } else {
      translated = translateAtom(body);
    }
  }

  const labelNote = clause.label ? ` (${clause.label.replace(/_/g, ' ')})` : '';
  const ioNote = clause.isIo ? ' [IO trace]' : '';
  const starNote = clause.isStarred ? ' [raw-memory / owned clause*]' : '';

  return {
    clause,
    plainEnglish: `${CLAUSE_PREFIX[clause.kind]}${labelNote}${ioNote}${starNote}: ${translated}.`,
    tags,
  };
}

export function humanizeFunction(fn: ParsedFunction): HumanizedFunction {
  const guarantees: string[] = [];
  const warnings: string[] = [];

  if (fn.inExternBlock || fn.isExtern) {
    warnings.push('Foreign (extern) contract is an unchecked axiom — Rattle assumes it without proof.');
  }
  if (fn.hasUnconfined) {
    warnings.push('Marked #[unconfined] — may perform exit or unconfined system effects.');
  }
  if (fn.effectiveTotal) {
    guarantees.push('Total (claimed to terminate on all valid inputs, assuming no OOM/stack overflow).');
  } else if (fn.clauses.some((c) => c.kind === 'total_if')) {
    guarantees.push('Conditionally total (depends on total_if condition).');
  } else {
    guarantees.push('Partial (termination not guaranteed).');
  }

  if (fn.effectiveNeverPanics) {
    guarantees.push('Never panics (claimed across all non-abort executions).');
  } else if (fn.clauses.some((c) => c.kind === 'panics_only_if')) {
    guarantees.push('May panic under its panics_only_if condition.');
  }

  if (!fn.isMain && fn.clauses.some((c) => c.isIo) && !fn.hasAlwaysIo) {
    warnings.push('Has requires/ensures io without always io — allows arbitrary IO.');
  }

  if (fn.isMain && !fn.hasAlwaysIo && !fn.clauses.some((c) => c.kind === 'limited_to')) {
    warnings.push('Entrypoint main has no always io or limited_to restriction.');
  }

  return {
    name: fn.name,
    line: fn.line,
    signature: fn.signatureRaw.replace(/\s+/g, ' ').trim(),
    guarantees,
    warnings,
    clauses: fn.clauses.map(humanizeClause),
  };
}
