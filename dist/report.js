export function formatMarkdownReport(sourcePath, summary) {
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
export function formatDiscoveryMarkdown(report) {
    const lines = [
        '# MCP Shield Local Discovery Report',
        '',
        `- **Configs Found:** ${report.configs_found} / ${report.scanned_candidates} candidates`,
        `- **Total Surface:** ${report.total_servers} servers, ${report.total_tools} tools`,
        `- **Aggregate Score:** \`${report.aggregate_score}/100\` (Grade **${report.aggregate_grade}**)`,
        `- **Aggregate Findings:** CRITICAL=${report.counts.CRITICAL}, HIGH=${report.counts.HIGH}, MEDIUM=${report.counts.MEDIUM}`,
        '',
        '| Client | Path | Grade | Score | Findings |',
        '|---|---|---|---:|---:|',
    ];
    for (const e of report.entries.filter((x) => x.exists)) {
        const grade = e.parseError ? 'ERROR' : (e.summary?.grade ?? 'N/A');
        const score = e.parseError ? 0 : (e.summary?.security_score ?? 100);
        const count = e.parseError ? 1 : (e.summary?.findings.length ?? 0);
        lines.push(`| ${e.client} | \`${e.path}\` | **${grade}** | ${score} | ${count} |`);
    }
    return lines.join('\n') + '\n';
}
export function formatSarifReport(sourcePath, summary) {
    const levelMap = {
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
                        version: '2.2.0',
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
