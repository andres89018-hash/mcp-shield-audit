#!/usr/bin/env node
import { readFile, writeFile } from 'node:fs/promises';
import { auditMcpConfig } from './auditor.js';
import { formatMarkdownReport, formatSarifReport } from './report.js';

function printHelp(): void {
  console.log(`mcpshield — Offline MCP Security Auditor

Usage:
  mcpshield audit <config-or-tools.json> [--json] [--report out.md] [--sarif out.sarif] [--fail-below <0-100>] [--block-on-critical]`);
}

export async function runCli(argv: string[]): Promise<number> {
  const [sub, ...rest] = argv;
  if (!sub || sub === '--help' || sub === '-h') {
    printHelp();
    return 0;
  }
  if (sub !== 'audit') {
    console.error(`Unknown subcommand: ${sub}`);
    printHelp();
    return 1;
  }

  let filePath = '';
  let asJson = false;
  let reportPath = '';
  let sarifPath = '';
  let failBelow: number | null = null;
  let blockOnCritical = false;

  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i]!;
    if (tok === '--json') asJson = true;
    else if (tok === '--block-on-critical') blockOnCritical = true;
    else if (tok === '--report') {
      reportPath = rest[i + 1] ?? '';
      i++;
    } else if (tok === '--sarif') {
      sarifPath = rest[i + 1] ?? '';
      i++;
    } else if (tok === '--fail-below') {
      const n = Number(rest[i + 1]);
      if (!Number.isFinite(n) || n < 0 || n > 100) {
        console.error('Invalid --fail-below value (expected 0-100).');
        return 1;
      }
      failBelow = n;
      i++;
    } else if (!tok.startsWith('--') && !filePath) {
      filePath = tok;
    } else {
      console.error(`Unknown argument: ${tok}`);
      return 1;
    }
  }

  if (!filePath) {
    printHelp();
    return 1;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(filePath, 'utf8')) as unknown;
  } catch (err) {
    console.error(`Failed to parse ${filePath}: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  const summary = auditMcpConfig(parsed);

  if (reportPath) {
    await writeFile(reportPath, formatMarkdownReport(filePath, summary), 'utf8');
  }
  if (sarifPath) {
    await writeFile(sarifPath, JSON.stringify(formatSarifReport(filePath, summary), null, 2) + '\n', 'utf8');
  }

  if (asJson) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(
      `SCORE: ${summary.security_score}/100 (${summary.grade}) | CRITICAL=${summary.counts.CRITICAL} HIGH=${summary.counts.HIGH} MEDIUM=${summary.counts.MEDIUM}`,
    );
    for (const f of summary.findings) {
      console.log(`  [${f.severity}] ${f.rule} @ ${f.target} -> ${f.remediation}`);
    }
  }

  if (blockOnCritical && summary.counts.CRITICAL > 0) return 2;
  if (failBelow !== null && summary.security_score < failBelow) return 2;
  return 0;
}

const isDirect =
  process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop() ?? '');
if (isDirect) {
  runCli(process.argv.slice(2))
    .then((c) => { process.exitCode = c; })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    });
}
