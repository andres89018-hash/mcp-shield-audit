import type { AuditSummary } from './types.js';

export function formatMarkdownReport(sourcePath: string, summary: AuditSummary): string {
  const lines = [
    `# MCP Shield Audit Report`,
    '',
    `- **Source:** \`${sourcePath}\``,
    `- **Security Score:** \`${summary.security_score}/100\` (Grade **${summary.grade}**)`,
    `- **Scanned:** ${summary.servers_scanned} servers, ${summary.tools_scanned} tools`,
    `- **Findings:** CRITICAL=${summary.counts.CRITICAL}, HIGH=${summary.counts.HIGH}, MEDIUM=${summary.counts.MEDIUM}`,
    '',
  ];

  if (summary.findings.length === 0) {
    lines.push('No security issues detected.');
    return lines.join('\n');
  }

  lines.push('| Severity | Rule | Target | Evidence | Remediation |');
  lines.push('|---|---|---|---|---|');
  for (const f of summary.findings) {
    const ev = f.evidence.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
    const rem = f.remediation.replace(/\|/g, '\\|');
    lines.push(`| ${f.severity} | \`${f.rule}\` | \`${f.target}\` | ${ev} | ${rem} |`);
  }
  return lines.join('\n');
}

export function formatSarifReport(sourcePath: string, summary: AuditSummary): Record<string, unknown> {
  const levelMap: Record<string, string> = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
  };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcp-shield-audit',
            version: '0.2.0',
            informationUri: 'https://github.com/andres89018-hash/mcp-shield-audit',
          },
        },
        results: summary.findings.map((f) => ({
          ruleId: f.rule,
          level: levelMap[f.severity] ?? 'warning',
          message: {
            text: `[${f.severity}] ${f.target}: ${f.evidence}. Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: sourcePath.replace(/\\/g, '/') },
                region: { startLine: 1 },
              },
            },
          ],
        })),
      },
    ],
  };
}
