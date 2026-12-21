import { RULE_CATALOG } from './analyzer';
import type { RepoAuditResult, Severity } from './types';

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  helpUri: string;
  defaultConfiguration: { level: 'error' | 'warning' };
}

export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning';
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number; endLine: number };
    };
  }>;
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
  }>;
}

function toSarifLevel(severity: Severity): 'error' | 'warning' {
  return severity === 'critical' || severity === 'high' ? 'error' : 'warning';
}

function toPosixPath(pathStr: string): string {
  return pathStr.replace(/\\/g, '/').replace(/^\.\//, '');
}

const THREAT_DOC_BASE = 'https://github.com/anthropics/rattle/blob/main/rattle/docs/';

export function buildSarifReport(repo: RepoAuditResult, version = '0.3.0'): SarifLog {
  const rules: SarifRule[] = RULE_CATALOG.map((r) => ({
    id: r.id,
    name: r.id,
    shortDescription: { text: r.title },
    fullDescription: { text: r.summary },
    helpUri: `${THREAT_DOC_BASE}${r.threatModelRef}`,
    defaultConfiguration: { level: toSarifLevel(r.defaultSeverity) },
  }));

  const results: SarifResult[] = [];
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
              region: { startLine, endLine },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'rattle-lens',
            version,
            informationUri: 'https://github.com/Aschere1/rattle-lens',
            rules,
          },
        },
        results,
      },
    ],
  };
}
