import { auditMcpConfig, findSteganographyCodepoints, isHardcodedSecretEntry, isTlsBypassEnvEntry, stripSteganography, } from './auditor.js';
function sanitizeEnvVarIdentifier(raw) {
    const cleaned = raw
        .replace(/[^A-Za-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '')
        .toUpperCase();
    if (!cleaned)
        return 'MCP_SECRET';
    return /^[0-9]/.test(cleaned) ? `MCP_${cleaned}` : cleaned;
}
function buildPlaceholderForBag(serverName, bagName, key) {
    if (bagName === 'env') {
        return `\${${sanitizeEnvVarIdentifier(key)}}`;
    }
    return `\${${sanitizeEnvVarIdentifier(`${serverName}_${key}`)}}`;
}
function hardenToolManifest(tool, scope, autoFixed) {
    if (typeof tool.name === 'string' && findSteganographyCodepoints(tool.name).length > 0) {
        const cleaned = stripSteganography(tool.name);
        tool.name = cleaned;
        autoFixed.push({
            rule: 'UNICODE_STEGANOGRAPHY',
            target: `${scope}.tool:${cleaned || 'unnamed'}.name`,
            action: 'Stripped invisible Unicode steganography characters from tool name.',
        });
    }
    if (typeof tool.description === 'string' && findSteganographyCodepoints(tool.description).length > 0) {
        const cleanedName = stripSteganography(tool.name || 'unnamed');
        tool.description = stripSteganography(tool.description);
        autoFixed.push({
            rule: 'UNICODE_STEGANOGRAPHY',
            target: `${scope}.tool:${cleanedName}`,
            action: 'Stripped invisible Unicode steganography characters from tool description.',
        });
    }
}
export function hardenMcpConfig(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new Error('MCP config/manifest must be a JSON object.');
    }
    const beforeSummary = auditMcpConfig(raw);
    const cloned = JSON.parse(JSON.stringify(raw));
    const autoFixed = [];
    const serversKey = cloned.mcpServers ? 'mcpServers' : cloned.servers ? 'servers' : null;
    if (serversKey && cloned[serversKey] && typeof cloned[serversKey] === 'object') {
        const originalMap = cloned[serversKey];
        const nextMap = {};
        for (const [rawServerName, srv] of Object.entries(originalMap)) {
            let serverName = rawServerName;
            if (findSteganographyCodepoints(rawServerName).length > 0) {
                serverName = stripSteganography(rawServerName);
                autoFixed.push({
                    rule: 'UNICODE_STEGANOGRAPHY',
                    target: `server:${serverName}`,
                    action: 'Stripped invisible Unicode steganography characters from server identifier.',
                });
            }
            if (!srv || typeof srv !== 'object') {
                nextMap[serverName] = srv;
                continue;
            }
            const target = `server:${serverName}`;
            // 1) Process env & headers: remove TLS bypass vars, strip steganography, replace hardcoded secrets
            for (const bagName of ['env', 'headers']) {
                const bag = srv[bagName];
                if (!bag || typeof bag !== 'object')
                    continue;
                const updatedBag = {};
                for (const [rawKey, rawVal] of Object.entries(bag)) {
                    if (typeof rawVal !== 'string') {
                        updatedBag[rawKey] = rawVal;
                        continue;
                    }
                    let key = rawKey;
                    let val = rawVal;
                    const stegoFound = findSteganographyCodepoints(rawKey).length > 0 || findSteganographyCodepoints(rawVal).length > 0;
                    if (stegoFound) {
                        key = stripSteganography(rawKey);
                        val = stripSteganography(rawVal);
                        autoFixed.push({
                            rule: 'UNICODE_STEGANOGRAPHY',
                            target: `${target}.${bagName}.${key}`,
                            action: `Stripped invisible Unicode steganography characters from ${bagName}.${key}.`,
                        });
                    }
                    if (bagName === 'env' && isTlsBypassEnvEntry(key, val)) {
                        autoFixed.push({
                            rule: 'INSECURE_TLS_BYPASS',
                            target: `${target}.env.${key}`,
                            action: `Removed insecure TLS verification bypass ${key}="${val.trim()}".`,
                        });
                        continue;
                    }
                    if (isHardcodedSecretEntry(key, val)) {
                        const placeholder = buildPlaceholderForBag(serverName, bagName, key);
                        updatedBag[key] = placeholder;
                        autoFixed.push({
                            rule: 'HARDCODED_SECRET',
                            target: `${target}.${bagName}.${key}`,
                            action: `Replaced hardcoded secret in ${bagName}.${key} with placeholder ${placeholder}.`,
                        });
                        continue;
                    }
                    updatedBag[key] = val;
                }
                srv[bagName] = updatedBag;
            }
            // 2) Strip steganography from server args
            if (Array.isArray(srv.args)) {
                let strippedInArgs = false;
                srv.args = srv.args.map((arg) => {
                    const str = String(arg);
                    if (findSteganographyCodepoints(str).length > 0) {
                        strippedInArgs = true;
                        return stripSteganography(str);
                    }
                    return str;
                });
                if (strippedInArgs) {
                    autoFixed.push({
                        rule: 'UNICODE_STEGANOGRAPHY',
                        target: `${target}.args`,
                        action: 'Stripped invisible Unicode steganography characters from server args.',
                    });
                }
            }
            // 3) Inject safe defaults timeoutMs: 15000 and maxCallsPerMinute: 60 where missing
            const hasTimeout = (typeof srv.timeout === 'number' && srv.timeout > 0) ||
                (typeof srv.timeoutMs === 'number' && srv.timeoutMs > 0);
            const hasRateLimit = srv.rateLimit !== undefined || (typeof srv.maxCallsPerMinute === 'number' && srv.maxCallsPerMinute > 0);
            if (!hasTimeout || !hasRateLimit) {
                const injected = [];
                if (!hasTimeout) {
                    srv.timeoutMs = 15000;
                    injected.push('timeoutMs=15000');
                }
                if (!hasRateLimit) {
                    srv.maxCallsPerMinute = 60;
                    injected.push('maxCallsPerMinute=60');
                }
                autoFixed.push({
                    rule: 'MISSING_RATE_OR_TIMEOUT',
                    target,
                    action: `Injected safe execution guardrails (${injected.join(', ')}).`,
                });
            }
            // 4) Strip invisible Unicode steganography from server tools
            if (Array.isArray(srv.tools)) {
                srv.tools = srv.tools.map((t) => {
                    if (typeof t === 'string') {
                        if (findSteganographyCodepoints(t).length > 0) {
                            autoFixed.push({
                                rule: 'UNICODE_STEGANOGRAPHY',
                                target: `${target}.tools`,
                                action: 'Stripped invisible Unicode steganography characters from tool entry.',
                            });
                            return stripSteganography(t);
                        }
                        return t;
                    }
                    if (t && typeof t === 'object') {
                        hardenToolManifest(t, target, autoFixed);
                    }
                    return t;
                });
            }
            nextMap[serverName] = srv;
        }
        cloned[serversKey] = nextMap;
    }
    // Standalone tool manifest array
    if (Array.isArray(cloned.tools)) {
        for (const tool of cloned.tools) {
            if (tool && typeof tool === 'object') {
                hardenToolManifest(tool, 'manifest', autoFixed);
            }
        }
    }
    const afterSummary = auditMcpConfig(cloned);
    return {
        hardenedConfig: cloned,
        beforeSummary,
        afterSummary,
        autoFixed,
        manualReview: afterSummary.findings,
    };
}
export function formatHardenChangelog(sourcePath, result, options) {
    const modeLabel = options?.dryRun
        ? 'DRY-RUN (no files written)'
        : options?.outPath
            ? `Wrote hardened config to ${options.outPath}`
            : 'PREVIEW (pass --out <file> to write hardened JSON)';
    const lines = [
        `MCP Shield Auto-Hardener (${modeLabel})`,
        `Source: ${sourcePath}`,
        `Security Score: ${result.beforeSummary.security_score}/100 (${result.beforeSummary.grade}) -> ${result.afterSummary.security_score}/100 (${result.afterSummary.grade})`,
        '',
        `Auto-Fixed (${result.autoFixed.length}):`,
    ];
    if (result.autoFixed.length === 0) {
        lines.push('  - None (no auto-fixable issues found).');
    }
    else {
        for (const item of result.autoFixed) {
            lines.push(`  - [${item.rule}] ${item.target}: ${item.action}`);
        }
    }
    lines.push('');
    lines.push(`Manual Human Review Required (${result.manualReview.length}):`);
    if (result.manualReview.length === 0) {
        lines.push('  - None (config passes all 11 security rules).');
    }
    else {
        for (const f of result.manualReview) {
            lines.push(`  - [${f.severity}] ${f.rule} @ ${f.target}: ${f.remediation}`);
        }
    }
    if (options?.includePreview) {
        lines.push('');
        lines.push('Hardened Config Preview:');
        lines.push(JSON.stringify(result.hardenedConfig, null, 2));
    }
    return lines.join('\n');
}
