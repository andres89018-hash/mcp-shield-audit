import { access, readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { auditMcpConfig, gradeFor, redactSecretsInText, SEVERITY_PENALTY, stripSteganography } from './auditor.js';
export function getDefaultDiscoveryCandidates(options) {
    const platform = options?.platform ?? process.platform;
    const home = options?.homeDir ?? homedir();
    const cwd = options?.cwd ?? process.cwd();
    const env = options?.env ?? process.env;
    const candidates = [];
    if (platform === 'win32') {
        const appData = env.APPDATA || join(home, 'AppData', 'Roaming');
        candidates.push({ client: 'Claude Desktop', path: join(appData, 'Claude', 'claude_desktop_config.json') }, { client: 'VS Code (User)', path: join(appData, 'Code', 'User', 'mcp.json') });
    }
    else if (platform === 'darwin') {
        candidates.push({
            client: 'Claude Desktop',
            path: join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
        }, {
            client: 'VS Code (User)',
            path: join(home, 'Library', 'Application Support', 'Code', 'User', 'mcp.json'),
        });
    }
    else {
        const xdgConfig = env.XDG_CONFIG_HOME || join(home, '.config');
        candidates.push({ client: 'Claude Desktop', path: join(xdgConfig, 'Claude', 'claude_desktop_config.json') }, { client: 'VS Code (User)', path: join(xdgConfig, 'Code', 'User', 'mcp.json') });
    }
    candidates.push({ client: 'Cursor (Global)', path: join(home, '.cursor', 'mcp.json') }, { client: 'Cursor (Workspace)', path: join(cwd, '.cursor', 'mcp.json') }, { client: 'Windsurf', path: join(home, '.codeium', 'windsurf', 'mcp_config.json') }, { client: 'Claude Code (Workspace)', path: join(cwd, '.mcp.json') }, { client: 'VS Code (Workspace)', path: join(cwd, '.vscode', 'mcp.json') }, { client: 'Gemini / Antigravity', path: join(home, '.gemini', 'config', 'mcp_config.json') }, { client: 'Antigravity', path: join(home, '.gemini', 'antigravity', 'mcp_config.json') });
    // Deduplicate resolved paths while preserving order
    const seen = new Set();
    return candidates.filter((c) => {
        const norm = resolve(c.path);
        if (seen.has(norm))
            return false;
        seen.add(norm);
        return true;
    });
}
async function pathExists(filePath) {
    try {
        await access(filePath);
        return true;
    }
    catch {
        return false;
    }
}
export async function discoverMcpConfigs(options) {
    const candidates = options?.paths && options.paths.length > 0
        ? options.paths.map((p, idx) => ({ client: `Custom Path #${idx + 1}`, path: p }))
        : getDefaultDiscoveryCandidates(options);
    const entries = [];
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
    let configsFound = 0;
    let totalServers = 0;
    let totalTools = 0;
    let totalPenalty = 0;
    for (const candidate of candidates) {
        const exists = await pathExists(candidate.path);
        if (!exists) {
            entries.push({
                client: candidate.client,
                path: candidate.path,
                exists: false,
                serverNames: [],
                envKeysRedacted: [],
            });
            continue;
        }
        configsFound++;
        let rawText = '';
        try {
            rawText = await readFile(candidate.path, 'utf8');
        }
        catch (err) {
            entries.push({
                client: candidate.client,
                path: candidate.path,
                exists: true,
                parseError: redactSecretsInText(err instanceof Error ? err.message : String(err)),
                serverNames: [],
                envKeysRedacted: [],
            });
            continue;
        }
        let parsed;
        try {
            parsed = JSON.parse(rawText);
        }
        catch (err) {
            entries.push({
                client: candidate.client,
                path: candidate.path,
                exists: true,
                parseError: `Invalid JSON: ${redactSecretsInText(err instanceof Error ? err.message : String(err))}`,
                serverNames: [],
                envKeysRedacted: [],
            });
            continue;
        }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            entries.push({
                client: candidate.client,
                path: candidate.path,
                exists: true,
                parseError: 'MCP config root must be a JSON object.',
                serverNames: [],
                envKeysRedacted: [],
            });
            continue;
        }
        const cfg = parsed;
        const serversMap = cfg.mcpServers ?? cfg.servers ?? {};
        const serverNames = [];
        const envKeysRedacted = [];
        for (const [srvName, srv] of Object.entries(serversMap)) {
            const cleanSrv = stripSteganography(srvName);
            serverNames.push(cleanSrv);
            if (srv && typeof srv === 'object') {
                for (const k of Object.keys(srv.env ?? {})) {
                    envKeysRedacted.push(`${cleanSrv}.env.${stripSteganography(k)}=[REDACTED]`);
                }
                for (const k of Object.keys(srv.headers ?? {})) {
                    envKeysRedacted.push(`${cleanSrv}.headers.${stripSteganography(k)}=[REDACTED]`);
                }
            }
        }
        const summary = auditMcpConfig(parsed);
        // Enforce strict secret redaction across every finding evidence field
        const redactedFindings = summary.findings.map((f) => ({
            ...f,
            evidence: redactSecretsInText(f.evidence),
        }));
        const safeSummary = {
            ...summary,
            findings: redactedFindings,
        };
        totalServers += safeSummary.servers_scanned;
        totalTools += safeSummary.tools_scanned;
        for (const f of safeSummary.findings) {
            counts[f.severity]++;
            totalPenalty += SEVERITY_PENALTY[f.severity];
        }
        entries.push({
            client: candidate.client,
            path: candidate.path,
            exists: true,
            serverNames,
            envKeysRedacted,
            summary: safeSummary,
        });
    }
    const aggregateScore = Math.max(0, 100 - totalPenalty);
    return {
        scanned_candidates: candidates.length,
        configs_found: configsFound,
        total_servers: totalServers,
        total_tools: totalTools,
        aggregate_score: aggregateScore,
        aggregate_grade: gradeFor(aggregateScore),
        counts,
        entries,
    };
}
