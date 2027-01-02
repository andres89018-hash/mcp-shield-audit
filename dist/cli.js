#!/usr/bin/env node
import { readFile, writeFile } from 'node:fs/promises';
import { auditMcpConfig } from './auditor.js';
import { discoverMcpConfigs } from './discover.js';
import { createMcpLockfile, verifyMcpLockfile } from './lockfile.js';
import { formatHardenChangelog, hardenMcpConfig } from './harden.js';
import { formatDiscoveryMarkdown, formatMarkdownReport, formatSarifReport } from './report.js';
function printHelp() {
    console.log(`mcpshield v2.2.0 — Offline MCP Security Auditor, Auto-Discoverer & Hardener

Usage:
  mcpshield audit <config-or-tools.json> [--json] [--report out.md] [--sarif out.sarif] [--fail-below <0-100>] [--block-on-critical]
  mcpshield discover [--home <dir>] [--cwd <dir>] [--path <file>...] [--json] [--report out.md] [--fail-below <0-100>] [--block-on-critical]
  mcpshield lock <config.json> [--out mcp-shield.lock.json] [--json]
  mcpshield verify-lock <config.json> --lock <mcp-shield.lock.json> [--json]
  mcpshield harden <config.json> [--out hardened.json] [--env-out .env.example] [--dry-run] [--json]`);
}
function extractEnvTemplate(hardenedConfig) {
    const placeholders = new Set();
    const raw = JSON.stringify(hardenedConfig ?? {});
    const re = /\$\{([A-Z0-9_]+)\}/g;
    let m;
    while ((m = re.exec(raw)) !== null) {
        if (m[1])
            placeholders.add(m[1]);
    }
    if (placeholders.size === 0) {
        return '# No secret placeholders required.\n';
    }
    const lines = ['# MCP Shield generated environment template', ''];
    for (const key of [...placeholders].sort()) {
        lines.push(`${key}=`);
    }
    return lines.join('\n') + '\n';
}
export async function runCli(argv) {
    const [sub, ...rest] = argv;
    if (!sub || sub === '--help' || sub === '-h') {
        printHelp();
        return 0;
    }
    if (sub === '--version' || sub === '-v') {
        console.log('2.2.0');
        return 0;
    }
    if (sub === 'lock' || sub === 'verify-lock') {
        let file = '';
        let out = 'mcp-shield.lock.json';
        let lockPath = '';
        let asJson = false;
        for (let i = 0; i < rest.length; i++) {
            const tok = rest[i];
            if (tok === '--json')
                asJson = true;
            else if (tok === '--out' && sub === 'lock')
                out = rest[++i] ?? out;
            else if (tok === '--lock' && sub === 'verify-lock')
                lockPath = rest[++i] ?? '';
            else if (!tok.startsWith('--') && !file)
                file = tok;
            else {
                console.error(`Unknown argument: ${tok}`);
                return 1;
            }
        }
        if (!file || (sub === 'verify-lock' && !lockPath)) {
            printHelp();
            return 1;
        }
        let cfg;
        try {
            cfg = JSON.parse(await readFile(file, 'utf8'));
            if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg))
                throw new Error('config must be a JSON object');
        }
        catch (err) {
            console.error(`Failed to parse ${file}: ${err instanceof Error ? err.message : String(err)}`);
            return 1;
        }
        if (sub === 'lock') {
            const lock = createMcpLockfile(cfg);
            await writeFile(out, JSON.stringify(lock, null, 2) + '\n', 'utf8');
            if (asJson)
                console.log(JSON.stringify(lock, null, 2));
            else {
                console.log(`LOCK written: ${out} | servers=${Object.keys(lock.servers).length} tools=${Object.keys(lock.tools).length} sha256=${lock.configSha256}`);
            }
            return 0;
        }
        let lock;
        try {
            lock = JSON.parse(await readFile(lockPath, 'utf8'));
        }
        catch (err) {
            console.error(`Failed to parse ${lockPath}: ${err instanceof Error ? err.message : String(err)}`);
            return 1;
        }
        const res = verifyMcpLockfile(cfg, lock);
        if (asJson)
            console.log(JSON.stringify(res, null, 2));
        else {
            console.log(res.ok ? 'LOCK OK: no drift detected.' : `RUG-PULL DRIFT: ${res.driftCount} change(s)`);
            for (const d of res.drifts)
                console.log(`  [${d.type}] ${d.target} -> ${d.detail}`);
        }
        return res.ok ? 0 : 2;
    }
    if (sub === 'discover') {
        let homeDir;
        let cwd;
        const customPaths = [];
        let asJson = false;
        let reportPath = '';
        let failBelow = null;
        let blockOnCritical = false;
        for (let i = 0; i < rest.length; i++) {
            const tok = rest[i];
            if (tok === '--json')
                asJson = true;
            else if (tok === '--block-on-critical')
                blockOnCritical = true;
            else if (tok === '--home') {
                homeDir = rest[++i];
            }
            else if (tok === '--cwd') {
                cwd = rest[++i];
            }
            else if (tok === '--path') {
                const p = rest[++i];
                if (p)
                    customPaths.push(p);
            }
            else if (tok === '--report') {
                reportPath = rest[++i] ?? '';
            }
            else if (tok === '--fail-below') {
                const n = Number(rest[++i]);
                if (!Number.isFinite(n) || n < 0 || n > 100) {
                    console.error('Invalid --fail-below value (expected 0-100).');
                    return 1;
                }
                failBelow = n;
            }
            else {
                console.error(`Unknown argument: ${tok}`);
                return 1;
            }
        }
        const report = await discoverMcpConfigs({
            homeDir,
            cwd,
            paths: customPaths.length > 0 ? customPaths : undefined,
        });
        if (reportPath) {
            await writeFile(reportPath, formatDiscoveryMarkdown(report), 'utf8');
        }
        if (asJson) {
            console.log(JSON.stringify(report, null, 2));
        }
        else {
            console.log(`DISCOVERED: ${report.configs_found}/${report.scanned_candidates} configs | SERVERS=${report.total_servers} TOOLS=${report.total_tools} | SCORE=${report.aggregate_score}/100 (${report.aggregate_grade})`);
            for (const entry of report.entries.filter((e) => e.exists)) {
                if (entry.parseError) {
                    console.log(`  [ERROR] ${entry.client} (${entry.path}): ${entry.parseError}`);
                }
                else if (entry.summary) {
                    console.log(`  [${entry.summary.grade}] ${entry.client} (${entry.path}) -> ${entry.summary.security_score}/100 (${entry.summary.findings.length} findings)`);
                }
            }
        }
        if (blockOnCritical && report.counts.CRITICAL > 0)
            return 2;
        if (failBelow !== null && report.aggregate_score < failBelow)
            return 2;
        return 0;
    }
    if (sub === 'harden') {
        let filePath = '';
        let outPath = '';
        let envOutPath = '';
        let dryRun = false;
        let asJson = false;
        for (let i = 0; i < rest.length; i++) {
            const tok = rest[i];
            if (tok === '--dry-run')
                dryRun = true;
            else if (tok === '--json')
                asJson = true;
            else if (tok === '--out')
                outPath = rest[++i] ?? '';
            else if (tok === '--env-out')
                envOutPath = rest[++i] ?? '';
            else if (!tok.startsWith('--') && !filePath)
                filePath = tok;
            else {
                console.error(`Unknown argument: ${tok}`);
                return 1;
            }
        }
        if (!filePath) {
            printHelp();
            return 1;
        }
        let parsed;
        try {
            parsed = JSON.parse(await readFile(filePath, 'utf8'));
        }
        catch (err) {
            console.error(`Failed to parse ${filePath}: ${err instanceof Error ? err.message : String(err)}`);
            return 1;
        }
        const result = hardenMcpConfig(parsed);
        if (!dryRun && outPath) {
            await writeFile(outPath, JSON.stringify(result.hardenedConfig, null, 2) + '\n', 'utf8');
        }
        if (!dryRun && envOutPath) {
            await writeFile(envOutPath, extractEnvTemplate(result.hardenedConfig), 'utf8');
        }
        if (asJson) {
            console.log(JSON.stringify(result, null, 2));
        }
        else {
            console.log(formatHardenChangelog(filePath, result, { outPath: outPath || undefined, dryRun }));
        }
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
    let failBelow = null;
    let blockOnCritical = false;
    for (let i = 0; i < rest.length; i++) {
        const tok = rest[i];
        if (tok === '--json')
            asJson = true;
        else if (tok === '--block-on-critical')
            blockOnCritical = true;
        else if (tok === '--report') {
            reportPath = rest[i + 1] ?? '';
            i++;
        }
        else if (tok === '--sarif') {
            sarifPath = rest[i + 1] ?? '';
            i++;
        }
        else if (tok === '--fail-below') {
            const n = Number(rest[i + 1]);
            if (!Number.isFinite(n) || n < 0 || n > 100) {
                console.error('Invalid --fail-below value (expected 0-100).');
                return 1;
            }
            failBelow = n;
            i++;
        }
        else if (!tok.startsWith('--') && !filePath) {
            filePath = tok;
        }
        else {
            console.error(`Unknown argument: ${tok}`);
            return 1;
        }
    }
    if (!filePath) {
        printHelp();
        return 1;
    }
    let parsed;
    try {
        parsed = JSON.parse(await readFile(filePath, 'utf8'));
    }
    catch (err) {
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
    }
    else {
        console.log(`SCORE: ${summary.security_score}/100 (${summary.grade}) | CRITICAL=${summary.counts.CRITICAL} HIGH=${summary.counts.HIGH} MEDIUM=${summary.counts.MEDIUM}`);
        for (const f of summary.findings) {
            console.log(`  [${f.severity}] ${f.rule} @ ${f.target} -> ${f.remediation}`);
        }
    }
    if (blockOnCritical && summary.counts.CRITICAL > 0)
        return 2;
    if (failBelow !== null && summary.security_score < failBelow)
        return 2;
    return 0;
}
const isDirect = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop() ?? '');
if (isDirect) {
    runCli(process.argv.slice(2))
        .then((c) => {
        process.exitCode = c;
    })
        .catch((err) => {
        console.error(err instanceof Error ? err.message : String(err));
        process.exitCode = 1;
    });
}
