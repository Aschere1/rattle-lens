import './styles.css';
import { auditFile, PRESETS } from './core';
import type { AuditResult, Finding, Severity } from './core';

type SourceMode = 'annotated' | 'edit';
type InspectorTab = 'findings' | 'contracts' | 'export';
type FilterMode = 'all' | Severity;

const THREAT_MODEL_BASE =
  'https://github.com/anthropics/rattle/blob/main/rattle/docs/';

const ACTION_SNIPPET = `name: rattle-lens audit
on: [pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Aschere1/rattle-lens@main
        with:
          path: '.'
          diff-base: 'origin/main'
          fail-on: 'critical'
          format: 'markdown'`;

const CLI_SNIPPET = `# Audit a repo, emit SARIF 2.1.0, or diff contracts vs main (Node >= 20)
git clone https://github.com/Aschere1/rattle-lens.git
node rattle-lens/bin/rattle-lens.mjs ./src --format sarif --fail-on high
node rattle-lens/bin/rattle-lens.mjs --diff origin/main --format prompt --fail-on high`;

const MCP_SNIPPET = `{
  "mcpServers": {
    "rattle-lens": {
      "command": "node",
      "args": ["/path/to/rattle-lens/bin/rattle-lens.mjs", "--mcp"]
    }
  }
}`;
// Tools: audit_rattle_code, audit_rattle_path, humanize_rattle_contracts, diff_rattle_contracts

const HOOK_SNIPPET = `{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "node /path/to/rattle-lens/bin/rattle-lens.mjs --hook --fail-on high"
          }
        ]
      }
    ]
  }
}`;

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toRawGitHubUrl(input: string): { rawUrl: string; filename: string } | null {
  try {
    const parsed = new URL(input.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;

    if (parsed.hostname === 'raw.githubusercontent.com') {
      const segs = parsed.pathname.split('/').filter(Boolean);
      const filename = segs.slice(3).join('/') || segs[segs.length - 1] || 'remote.rt';
      return { rawUrl: parsed.toString(), filename };
    }

    if (parsed.hostname === 'github.com') {
      const parts = parsed.pathname.split('/').filter(Boolean);
      // /:owner/:repo/blob/:ref/:path...
      if (parts.length >= 5 && parts[2] === 'blob') {
        const [owner, repo, , ref, ...fileParts] = parts;
        const path = fileParts.join('/');
        return {
          rawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${ref}/${path}`,
          filename: path,
        };
      }
    }
    return null;
  } catch {
    return null;
  }
}

interface AppState {
  activePresetId: string | null;
  filename: string;
  source: string;
  attribution: string;
  sourceUrl?: string;
  mode: SourceMode;
  tab: InspectorTab;
  filter: FilterMode;
  audit: AuditResult;
}

const initialPreset = PRESETS[0];

const state: AppState = {
  activePresetId: initialPreset.id,
  filename: initialPreset.filename,
  source: initialPreset.source,
  attribution: initialPreset.attribution,
  sourceUrl: initialPreset.sourceUrl,
  mode: 'annotated',
  tab: 'findings',
  filter: 'all',
  audit: auditFile(initialPreset.filename, initialPreset.source),
};

// DOM references
const presetSelect = document.getElementById('preset-select') as HTMLSelectElement;
const presetBar = document.getElementById('preset-bar') as HTMLDivElement;
const filenameChip = document.getElementById('filename-chip') as HTMLSpanElement;
const modeAnnotatedBtn = document.getElementById('mode-annotated') as HTMLButtonElement;
const modeEditBtn = document.getElementById('mode-edit') as HTMLButtonElement;
const annotatedView = document.getElementById('annotated-view') as HTMLDivElement;
const sourceEditor = document.getElementById('source-editor') as HTMLTextAreaElement;
const sourceAttribution = document.getElementById('source-attribution') as HTMLDivElement;
const githubUrlInput = document.getElementById('github-url-input') as HTMLInputElement;
const loadUrlBtn = document.getElementById('load-url-btn') as HTMLButtonElement;
const inspectorPanel = document.getElementById('inspector-panel') as HTMLElement;
const metricsStrip = document.getElementById('metrics-strip') as HTMLDivElement;
const countFindings = document.getElementById('count-findings') as HTMLSpanElement;
const countContracts = document.getElementById('count-contracts') as HTMLSpanElement;
const tabFindings = document.getElementById('tab-findings') as HTMLDivElement;
const tabContracts = document.getElementById('tab-contracts') as HTMLDivElement;
const tabExport = document.getElementById('tab-export') as HTMLDivElement;
const toastEl = document.getElementById('toast') as HTMLDivElement;

let toastTimer: number | undefined;
function showToast(message: string): void {
  toastEl.textContent = message;
  toastEl.classList.add('is-visible');
  toastEl.setAttribute('aria-hidden', 'false');
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastEl.classList.remove('is-visible');
    toastEl.setAttribute('aria-hidden', 'true');
  }, 2500);
}

function pulseInspector(): void {
  inspectorPanel.classList.remove('is-pulsing');
  void inspectorPanel.offsetWidth;
  inspectorPanel.classList.add('is-pulsing');
  window.setTimeout(() => inspectorPanel.classList.remove('is-pulsing'), 420);
}

function scrollToSourceLine(line: number): void {
  if (state.mode !== 'annotated') {
    setSourceMode('annotated');
  }
  const el = annotatedView.querySelector<HTMLElement>(`[data-line="${line}"]`);
  if (!el) return;
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.classList.remove('is-flash');
  void el.offsetWidth;
  el.classList.add('is-flash');
  window.setTimeout(() => el.classList.remove('is-flash'), 480);
}

function jumpToFinding(findingId: string): void {
  setTab('findings');
  if (state.filter !== 'all') {
    state.filter = 'all';
    renderFindings();
  }
  const row = tabFindings.querySelector<HTMLElement>(`[data-finding-id="${findingId}"]`);
  if (!row) return;
  row.scrollIntoView({ behavior: 'smooth', block: 'center' });
  row.classList.remove('is-flash');
  void row.offsetWidth;
  row.classList.add('is-flash');
  window.setTimeout(() => row.classList.remove('is-flash'), 480);
}

async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Copied ${label}`);
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    document.body.removeChild(area);
    showToast(`Copied ${label}`);
  }
}

function initPresetControls(): void {
  presetSelect.innerHTML = PRESETS.map(
    (p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.label)}</option>`
  ).join('');

  presetBar.innerHTML = PRESETS.map(
    (p) =>
      `<button type="button" class="preset-chip" data-preset="${escapeHtml(p.id)}">${escapeHtml(p.shortLabel)}</button>`
  ).join('');

  presetSelect.addEventListener('change', () => {
    selectPreset(presetSelect.value);
  });

  presetBar.addEventListener('click', (e) => {
    const target = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-preset]');
    if (!target?.dataset.preset) return;
    selectPreset(target.dataset.preset);
  });
}

function selectPreset(presetId: string): void {
  const preset = PRESETS.find((p) => p.id === presetId);
  if (!preset) return;
  state.activePresetId = preset.id;
  state.filename = preset.filename;
  state.source = preset.source;
  state.attribution = preset.attribution;
  state.sourceUrl = preset.sourceUrl;
  state.filter = 'all';
  sourceEditor.value = preset.source;
  recompute(true);
}

function setSourceMode(mode: SourceMode): void {
  state.mode = mode;
  const isAnnotated = mode === 'annotated';
  modeAnnotatedBtn.classList.toggle('is-active', isAnnotated);
  modeAnnotatedBtn.setAttribute('aria-selected', String(isAnnotated));
  modeEditBtn.classList.toggle('is-active', !isAnnotated);
  modeEditBtn.setAttribute('aria-selected', String(!isAnnotated));
  annotatedView.classList.toggle('is-hidden', !isAnnotated);
  sourceEditor.classList.toggle('is-hidden', isAnnotated);
}

function setTab(tab: InspectorTab): void {
  state.tab = tab;
  document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach((btn) => {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  tabFindings.classList.toggle('is-active', tab === 'findings');
  tabContracts.classList.toggle('is-active', tab === 'contracts');
  tabExport.classList.toggle('is-active', tab === 'export');
}

function renderAnnotatedSource(): void {
  const { file, findings } = state.audit;
  const byLine = new Map<number, Finding[]>();
  for (const f of findings) {
    const arr = byLine.get(f.line) ?? [];
    arr.push(f);
    byLine.set(f.line, arr);
  }

  const clauseLines = new Set<number>();
  for (const fn of file.functions) {
    for (const c of fn.clauses) {
      for (let l = c.startLine; l <= c.endLine; l++) {
        clauseLines.add(l);
      }
    }
  }

  const html = file.lines
    .map((lineText, idx) => {
      const lineNo = idx + 1;
      const lineFindings = byLine.get(lineNo) ?? [];
      const hasCritical = lineFindings.some((f) => f.severity === 'critical');
      const hasHigh = lineFindings.some((f) => f.severity === 'high');
      const hasMedium = lineFindings.some((f) => f.severity === 'medium');
      const hasClause = clauseLines.has(lineNo);

      let rowClass = 'code-line';
      if (hasCritical) rowClass += ' has-critical';
      else if (hasHigh) rowClass += ' has-high';
      else if (hasMedium) rowClass += ' has-medium';
      else if (hasClause) rowClass += ' has-contract';

      const markers: string[] = [];
      for (const f of lineFindings.slice(0, 2)) {
        markers.push(
          `<button type="button" class="line-pill ${f.severity}" data-finding-jump="${escapeHtml(f.id)}" title="${escapeHtml(f.title)}">${escapeHtml(f.ruleId)}</button>`
        );
      }
      if (lineFindings.length === 0 && hasClause) {
        markers.push('<span class="line-pill clause">contract</span>');
      }

      return `<div class="${rowClass}" data-line="${lineNo}"><span class="line-num">${lineNo}</span><span class="line-code">${escapeHtml(lineText || ' ')}</span><span class="line-markers">${markers.join('')}</span></div>`;
    })
    .join('');

  annotatedView.innerHTML = `<div class="code-lines">${html}</div>`;
}

function renderMetrics(): void {
  const { metrics } = state.audit;
  metricsStrip.innerHTML = `
    <div class="metric-cell">
      <div class="metric-label">Trust score</div>
      <div class="metric-value">
        <span>${metrics.score}</span>
        <span class="grade-badge grade-${metrics.grade}">${metrics.grade}</span>
      </div>
    </div>
    <div class="metric-cell">
      <div class="metric-label">Critical</div>
      <div class="metric-value ${metrics.critical > 0 ? 'val-critical' : ''}">
        <span>${metrics.critical}</span>
        <span class="metric-unit">items</span>
      </div>
    </div>
    <div class="metric-cell">
      <div class="metric-label">High</div>
      <div class="metric-value ${metrics.high > 0 ? 'val-high' : ''}">
        <span>${metrics.high}</span>
        <span class="metric-unit">items</span>
      </div>
    </div>
    <div class="metric-cell">
      <div class="metric-label">Clauses</div>
      <div class="metric-value">
        <span>${metrics.contractClauseCount}</span>
        <span class="metric-unit">in ${metrics.functionCount} fn</span>
      </div>
    </div>
  `;

  countFindings.textContent = String(metrics.totalFindings);
  countContracts.textContent = String(state.audit.contracts.length);
}

function renderFindings(): void {
  const { findings, metrics } = state.audit;
  const visible =
    state.filter === 'all'
      ? findings
      : findings.filter((f) => f.severity === state.filter);

  const quickCopyBtn =
    metrics.totalFindings > 0
      ? `<button type="button" class="btn btn-secondary btn-sm filter-bar-action" id="quick-copy-prompt-btn">Copy AI Fix Prompt</button>`
      : '';

  const filterBar = `
    <div class="filter-bar" role="group" aria-label="Filter findings by severity">
      <button type="button" class="filter-chip ${state.filter === 'all' ? 'is-active' : ''}" data-filter="all">All (${metrics.totalFindings})</button>
      <button type="button" class="filter-chip ${state.filter === 'critical' ? 'is-active' : ''}" data-filter="critical">Critical (${metrics.critical})</button>
      <button type="button" class="filter-chip ${state.filter === 'high' ? 'is-active' : ''}" data-filter="high">High (${metrics.high})</button>
      <button type="button" class="filter-chip ${state.filter === 'medium' ? 'is-active' : ''}" data-filter="medium">Medium (${metrics.medium})</button>
      ${quickCopyBtn}
    </div>
  `;

  const bindQuickCopy = () => {
    document.getElementById('quick-copy-prompt-btn')?.addEventListener('click', () => {
      void copyText(state.audit.fixPrompt, 'AI fix prompt');
    });
  };

  if (visible.length === 0) {
    tabFindings.innerHTML = `${filterBar}<div class="empty-state">${
      metrics.totalFindings === 0
        ? 'No trust-boundary issues flagged by rules RT-001 to RT-012.'
        : 'No findings match the selected severity filter.'
    }</div>`;
    bindQuickCopy();
    return;
  }

  const rows = visible
    .map((f) => {
      const lineLabel = f.endLine > f.line ? `L${f.line}–${f.endLine}` : `L${f.line}`;
      const docUrl = `${THREAT_MODEL_BASE}${f.threatModelRef}`;
      return `
        <article class="finding-row" data-finding-id="${escapeHtml(f.id)}">
          <div class="finding-top">
            <div class="finding-meta">
              <span class="sev-badge ${f.severity}">${f.severity}</span>
              <span class="rule-code">${escapeHtml(f.ruleId)}</span>
            </div>
            <button type="button" class="line-jump-btn" data-jump-line="${f.line}">${lineLabel}</button>
          </div>
          <h3 class="finding-title">${escapeHtml(f.title)}</h3>
          <p class="finding-detail">${escapeHtml(f.whyItMatters)}</p>
          <p class="finding-fix"><strong>Fix:</strong> ${escapeHtml(f.remediation)}</p>
          <a class="finding-ref" href="${escapeHtml(docUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(f.threatModelRef)}</a>
        </article>
      `;
    })
    .join('');

  tabFindings.innerHTML = filterBar + rows;
  bindQuickCopy();
}

function renderContracts(): void {
  const { file, contracts } = state.audit;
  const parts: string[] = [];

  if (file.ghostImports.length > 0 || file.unsafeImpls.length > 0) {
    parts.push('<div class="section-band">Ghost Imports &amp; Unsafe Models</div>');
    for (const g of file.ghostImports) {
      parts.push(`
        <div class="contract-row">
          <div class="contract-head">
            <span class="contract-name">ghost import</span>
            <button type="button" class="line-jump-btn" data-jump-line="${g.line}">L${g.line}</button>
          </div>
          <pre class="clause-raw">${escapeHtml(g.raw)}</pre>
        </div>
      `);
    }
    for (const impl of file.unsafeImpls) {
      const fields = impl.ghostFields
        .map(
          (gf) =>
            `<div class="clause-item"><p class="clause-plain">Ghost field <code>${escapeHtml(gf.name)}</code> (L${gf.line})</p><pre class="clause-raw">${escapeHtml(gf.body)}</pre></div>`
        )
        .join('');
      parts.push(`
        <div class="contract-row">
          <div class="contract-head">
            <span class="contract-name">unsafe impl ${escapeHtml(impl.traitName)}${impl.targetType ? ` for ${escapeHtml(impl.targetType)}` : ''}</span>
            <button type="button" class="line-jump-btn" data-jump-line="${impl.line}">L${impl.line}</button>
          </div>
          ${fields || '<p class="finding-detail">Manual trait implementation without ghost model fields.</p>'}
        </div>
      `);
    }
  }

  parts.push(`<div class="section-band">Functions (${contracts.length})</div>`);

  if (contracts.length === 0) {
    parts.push(
      '<div class="empty-state">No Rattle function declarations parsed in this file type.</div>'
    );
  } else {
    for (const fn of contracts) {
      const tags: string[] = [];
      for (const g of fn.guarantees) {
        const cls = g.startsWith('Total') || g.startsWith('Never') ? 'pill-tag good' : 'pill-tag';
        tags.push(`<span class="${cls}">${escapeHtml(g)}</span>`);
      }
      for (const w of fn.warnings) {
        tags.push(`<span class="pill-tag warn">${escapeHtml(w)}</span>`);
      }

      const clausesHtml =
        fn.clauses.length > 0
          ? fn.clauses
              .map(
                (c) => `
                <div class="clause-item">
                  <p class="clause-plain">${escapeHtml(c.plainEnglish)}</p>
                  <pre class="clause-raw">L${c.clause.startLine}: ${escapeHtml(c.clause.raw)}</pre>
                </div>`
              )
              .join('')
          : '<p class="finding-detail">No explicit requires / ensures / always clauses attached.</p>';

      parts.push(`
        <article class="contract-row">
          <div class="contract-head">
            <span class="contract-name">${escapeHtml(fn.name)}</span>
            <button type="button" class="line-jump-btn" data-jump-line="${fn.line}">L${fn.line}</button>
          </div>
          <p class="contract-sig">${escapeHtml(fn.signature)}</p>
          <div class="guarantee-list">${tags.join('')}</div>
          ${clausesHtml}
        </article>
      `);
    }
  }

  tabContracts.innerHTML = parts.join('');
}

function renderExport(): void {
  const { markdown, fixPrompt } = state.audit;
  tabExport.innerHTML = `
    <div class="export-section">
      <div class="export-head">
        <h3 class="export-title">AI Fix Prompt</h3>
        <button type="button" class="btn btn-primary btn-sm" id="copy-prompt-btn">Copy Fix Prompt</button>
      </div>
      <pre class="code-block code-block-wrap">${escapeHtml(fixPrompt)}</pre>
    </div>
    <div class="export-section">
      <div class="export-head">
        <h3 class="export-title">MCP Server (4 Tools: Audit, Humanize &amp; Diff)</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="copy-mcp-btn">Copy JSON</button>
      </div>
      <pre class="code-block">${escapeHtml(MCP_SNIPPET)}</pre>
    </div>
    <div class="export-section">
      <div class="export-head">
        <h3 class="export-title">Claude Code Hook (Auto-Block Cheating Contracts)</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="copy-hook-btn">Copy Hook</button>
      </div>
      <pre class="code-block">${escapeHtml(HOOK_SNIPPET)}</pre>
    </div>
    <div class="export-section">
      <div class="export-head">
        <h3 class="export-title">PR Comment (Markdown)</h3>
        <button type="button" class="btn btn-secondary btn-sm" id="copy-md-btn">Copy Markdown</button>
      </div>
      <pre class="code-block">${escapeHtml(markdown)}</pre>
    </div>
    <div class="export-section">
      <div class="export-head">
        <h3 class="export-title">GitHub Action &amp; Local CLI</h3>
        <div class="export-actions">
          <button type="button" class="btn btn-secondary btn-sm" id="copy-action-btn">Copy YAML</button>
          <button type="button" class="btn btn-secondary btn-sm" id="copy-cli-btn">Copy CLI</button>
        </div>
      </div>
      <pre class="code-block">${escapeHtml(ACTION_SNIPPET)}

${escapeHtml(CLI_SNIPPET)}</pre>
    </div>
  `;

  document.getElementById('copy-prompt-btn')?.addEventListener('click', () => {
    void copyText(fixPrompt, 'AI fix prompt');
  });
  document.getElementById('copy-mcp-btn')?.addEventListener('click', () => {
    void copyText(MCP_SNIPPET, 'MCP config');
  });
  document.getElementById('copy-hook-btn')?.addEventListener('click', () => {
    void copyText(HOOK_SNIPPET, 'Claude Code hook config');
  });
  document.getElementById('copy-md-btn')?.addEventListener('click', () => {
    void copyText(markdown, 'Markdown report');
  });
  document.getElementById('copy-action-btn')?.addEventListener('click', () => {
    void copyText(ACTION_SNIPPET, 'GitHub Action YAML');
  });
  document.getElementById('copy-cli-btn')?.addEventListener('click', () => {
    void copyText(CLI_SNIPPET, 'CLI command');
  });
}

function renderHeaderAndMeta(): void {
  filenameChip.textContent = state.filename;
  if (state.activePresetId) {
    presetSelect.value = state.activePresetId;
  }
  presetBar.querySelectorAll<HTMLButtonElement>('[data-preset]').forEach((btn) => {
    btn.classList.toggle('is-active', btn.dataset.preset === state.activePresetId);
  });

  if (state.sourceUrl) {
    sourceAttribution.innerHTML = `${escapeHtml(state.attribution)} · <a href="${escapeHtml(state.sourceUrl)}" target="_blank" rel="noopener noreferrer">View upstream</a>`;
  } else {
    sourceAttribution.textContent = state.attribution;
  }
}

function recompute(withPulse: boolean): void {
  state.audit = auditFile(state.filename, state.source);
  renderHeaderAndMeta();
  renderAnnotatedSource();
  renderMetrics();
  renderFindings();
  renderContracts();
  renderExport();
  if (withPulse) pulseInspector();
}

// Event bindings
modeAnnotatedBtn.addEventListener('click', () => setSourceMode('annotated'));
modeEditBtn.addEventListener('click', () => setSourceMode('edit'));

let editTimer: number | undefined;
sourceEditor.addEventListener('input', () => {
  state.source = sourceEditor.value;
  state.activePresetId = null;
  state.attribution = 'Local edited buffer — audited 100% client-side in your browser.';
  state.sourceUrl = undefined;
  window.clearTimeout(editTimer);
  editTimer = window.setTimeout(() => recompute(true), 120);
});

document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.tab as InspectorTab;
    setTab(tab);
  });
});

annotatedView.addEventListener('click', (e) => {
  const pill = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-finding-jump]');
  if (!pill?.dataset.findingJump) return;
  jumpToFinding(pill.dataset.findingJump);
});

inspectorPanel.addEventListener('click', (e) => {
  const jump = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-jump-line]');
  if (jump?.dataset.jumpLine) {
    scrollToSourceLine(Number(jump.dataset.jumpLine));
    return;
  }

  const filterBtn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-filter]');
  if (filterBtn?.dataset.filter) {
    state.filter = filterBtn.dataset.filter as FilterMode;
    renderFindings();
  }
});

async function handleLoadUrl(): Promise<void> {
  const raw = githubUrlInput.value.trim();
  const converted = toRawGitHubUrl(raw);
  if (!converted) {
    showToast('Enter a valid github.com/.../blob/... or raw.githubusercontent.com URL');
    return;
  }

  loadUrlBtn.disabled = true;
  loadUrlBtn.textContent = 'Loading…';
  try {
    const res = await fetch(converted.rawUrl);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const text = await res.text();
    state.activePresetId = null;
    state.filename = converted.filename;
    state.source = text;
    state.attribution = 'Fetched directly from GitHub in your browser (no server proxy).';
    state.sourceUrl = raw;
    state.filter = 'all';
    sourceEditor.value = text;
    recompute(true);
    showToast(`Loaded ${converted.filename}`);
  } catch (err) {
    showToast(`Failed to load URL: ${err instanceof Error ? err.message : 'network error'}`);
  } finally {
    loadUrlBtn.disabled = false;
    loadUrlBtn.textContent = 'Load URL';
  }
}

loadUrlBtn.addEventListener('click', () => {
  void handleLoadUrl();
});

githubUrlInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    void handleLoadUrl();
  }
});

// Boot
initPresetControls();
sourceEditor.value = state.source;
recompute(false);
