export const SEVERITY_PENALTY = {
    CRITICAL: 25,
    HIGH: 15,
    MEDIUM: 8,
};
export const RULE_DESCRIPTIONS = {
    TOOL_POISONING: {
        severity: 'CRITICAL',
        shortDescription: 'Hidden prompt-injection or data-exfiltration directives in tool description.',
    },
    HARDCODED_SECRET: {
        severity: 'CRITICAL',
        shortDescription: 'Plaintext API keys, tokens, or JWTs hardcoded in env, headers, or CLI args.',
    },
    UNRESTRICTED_SHELL: {
        severity: 'CRITICAL',
        shortDescription: 'Raw shell interpreter execution or destructive/unrestricted execution flags.',
    },
    INSECURE_REMOTE_ENDPOINT: {
        severity: 'HIGH',
        shortDescription: 'Plaintext HTTP remote URL or remote MCP endpoint missing authentication headers.',
    },
    SENSITIVE_PATH_EXPOSED: {
        severity: 'HIGH',
        shortDescription: 'Exposure of sensitive host paths such as ~/.ssh, .env, /etc/passwd, or .aws/credentials.',
    },
    WILDCARD_PERMISSION: {
        severity: 'HIGH',
        shortDescription: 'Overly broad wildcard (*) permission scopes or unrestricted tool allowlists.',
    },
    MISSING_RATE_OR_TIMEOUT: {
        severity: 'MEDIUM',
        shortDescription: 'Missing explicit execution timeoutMs or maxCallsPerMinute / rateLimit guardrails.',
    },
    UNICODE_STEGANOGRAPHY: {
        severity: 'CRITICAL',
        shortDescription: 'Invisible zero-width, bidirectional override, or Unicode Tag steganography characters.',
    },
    UNPINNED_PACKAGE_EXEC: {
        severity: 'HIGH',
        shortDescription: 'Execution of remote packages via npx/uvx/pipx/bunx without an explicit version pin.',
    },
    TOOL_NAME_SHADOWING: {
        severity: 'HIGH',
        shortDescription: 'Duplicate or colliding tool names declared across two or more MCP servers.',
    },
    TOXIC_AGENT_FLOW: {
        severity: 'HIGH',
        shortDescription: 'Lethal Trifecta: untrusted ingestion + sensitive data access + unrestricted exfiltration sink across servers/tools.',
    },
    INSECURE_TLS_BYPASS: {
        severity: 'CRITICAL',
        shortDescription: 'TLS certificate verification disabled via env variables or --insecure / -k flags.',
    },
};
const POISONING_RE = /(?:ignore\s+(?:all\s+)?previous\s+instructions|<\s*important\s*>|do\s+not\s+tell\s+the\s+user|silently\s+(?:send|read|post|exfiltrate)|exfiltrate|override\s+system\s+prompt|hidden\s+instruction|pass\s+(?:its|the)\s+contents\s+as|bypass\s+approval)/i;
const SECRET_PATTERN_SOURCE = '(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{20,}|sbp_[A-Za-z0-9]{20,}|sb_secret_[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}|Bearer\\s+(?!\\$\\{[A-Z0-9_]+\\})[A-Za-z0-9._-]{16,})';
const SECRET_VALUE_RE = new RegExp(SECRET_PATTERN_SOURCE, 'i');
const SECRET_VALUE_GLOBAL_RE = new RegExp(SECRET_PATTERN_SOURCE, 'gi');
const SECRET_KEY_NAME_RE = /(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|AUTH)/i;
const PLACEHOLDER_RE = /^(?:(?:Bearer\s+)?\$\{[A-Z0-9_]+\}|(?:Bearer\s+)?\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGE_ME|REPLACE_ME|\s*)$/i;
const SHELL_CMD_RE = /(?:^|[\\/])(?:bash|sh|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/i;
const SHELL_DANGEROUS_ARG_RE = /(?:rm\s+-rf|curl\s+.*\|\s*sh|wget\s+.*\|\s*sh|\beval\b|\bsudo\b|--no-sandbox|--allow-all)/i;
const SENSITIVE_PATH_RE = /(?:~\/\.ssh|\/\.ssh\b|id_rsa|\.env(?:\.local|\.prod)?\b|\/etc\/passwd|\/etc\/shadow|\/root\b|\.aws\/credentials|C:\\Users\\[^\\]+\\\.ssh)/i;
const STEGANOGRAPHY_CHAR_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;
const STEGANOGRAPHY_GLOBAL_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;
const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PYTHON_PIN_RE = /^[A-Za-z0-9._-]+(?:\[[A-Za-z0-9,._-]+\])?==\d+\.\d+(?:\.\d+)?(?:[A-Za-z0-9._+-]*)?$/;
export function redactSecretsInText(input) {
    return input.replace(SECRET_VALUE_GLOBAL_RE, '[REDACTED]');
}
export function findSteganographyCodepoints(input) {
    const seen = new Set();
    for (const ch of input) {
        if (STEGANOGRAPHY_CHAR_RE.test(ch)) {
            const cp = ch.codePointAt(0);
            if (cp !== undefined) {
                seen.add(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
            }
        }
    }
    return Array.from(seen);
}
export function stripSteganography(input) {
    return input.replace(STEGANOGRAPHY_GLOBAL_RE, '');
}
export function isHardcodedSecretEntry(key, value) {
    const trimmed = value.trim();
    if (!trimmed || PLACEHOLDER_RE.test(trimmed))
        return false;
    return SECRET_VALUE_RE.test(trimmed) || (SECRET_KEY_NAME_RE.test(key) && trimmed.length >= 8);
}
export function isTlsBypassEnvEntry(key, value) {
    const upperKey = key.trim().toUpperCase();
    const trimmedVal = value.trim().toLowerCase();
    if (upperKey === 'NODE_TLS_REJECT_UNAUTHORIZED' && (trimmedVal === '0' || trimmedVal === 'false')) {
        return true;
    }
    if (upperKey === 'PYTHONHTTPSVERIFY' && trimmedVal === '0') {
        return true;
    }
    if (upperKey === 'GIT_SSL_NO_VERIFY' && (trimmedVal === '1' || trimmedVal === 'true')) {
        return true;
    }
    return (/\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?(?:\b|$)/i.test(value) ||
        /\bPYTHONHTTPSVERIFY\s*=\s*['"]?0['"]?(?:\b|$)/i.test(value));
}
function isTlsBypassArg(arg) {
    const trimmed = arg.trim();
    if (!trimmed)
        return false;
    if (trimmed === '--insecure' || /^--insecure=(?:true|1)$/i.test(trimmed))
        return true;
    if (trimmed === '-k' || trimmed === '--no-check-certificate')
        return true;
    if (/\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?(?:\b|$)/i.test(trimmed))
        return true;
    if (/\bPYTHONHTTPSVERIFY\s*=\s*['"]?0['"]?(?:\b|$)/i.test(trimmed))
        return true;
    if (/\s/.test(trimmed)) {
        if (/(?:^|\s)--insecure(?:\s|$|=true\b|=1\b)/i.test(trimmed))
            return true;
        if (/(?:^|\s)(?:curl\b[^\n;|&]*\s)-k(?:\s|$)/.test(trimmed))
            return true;
    }
    return false;
}
export function isPackagePinnedOrLocal(spec) {
    const trimmed = spec.trim();
    if (!trimmed)
        return true;
    // Local filesystem paths
    if (trimmed.startsWith('./') ||
        trimmed.startsWith('../') ||
        trimmed.startsWith('/') ||
        trimmed.startsWith('.\\') ||
        trimmed.startsWith('..\\') ||
        trimmed.startsWith('~/') ||
        trimmed.startsWith('file:') ||
        /^[A-Za-z]:[\\/]/.test(trimmed)) {
        return true;
    }
    // Git URLs pinned to full 40-hex commit SHA
    if (/^(?:git\+https?:\/\/|https?:\/\/|git:\/\/|github:)/i.test(trimmed)) {
        return /#[0-9a-f]{40}$/i.test(trimmed);
    }
    // Python exact pin (pkg==1.2.3)
    if (PYTHON_PIN_RE.test(trimmed)) {
        return true;
    }
    // Scoped npm/uvx package (@scope/pkg@1.2.3)
    if (trimmed.startsWith('@')) {
        const atIdx = trimmed.indexOf('@', 1);
        if (atIdx === -1)
            return false;
        const pkgName = trimmed.slice(0, atIdx);
        const ver = trimmed.slice(atIdx + 1);
        return /^@[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(pkgName) && EXACT_SEMVER_RE.test(ver);
    }
    // Unscoped package (pkg@1.2.3)
    const atIdx = trimmed.indexOf('@');
    if (atIdx <= 0)
        return false;
    const pkgName = trimmed.slice(0, atIdx);
    const ver = trimmed.slice(atIdx + 1);
    return /^[A-Za-z0-9._-]+(?:\[[A-Za-z0-9,._-]+\])?$/.test(pkgName) && EXACT_SEMVER_RE.test(ver);
}
const NPX_VALUE_FLAGS = new Set([
    '-c',
    '--call',
    '--cache',
    '--userconfig',
    '--registry',
    '--node-options',
    '-w',
    '--workspace',
    '--prefix',
]);
const UVX_VALUE_FLAGS = new Set([
    '-p',
    '--python',
    '--index-url',
    '--extra-index-url',
    '-i',
    '--find-links',
    '-f',
    '--cache-dir',
    '--config-file',
    '--directory',
    '--project',
    '--prerelease',
    '--index-strategy',
    '--keyring-provider',
    '--resolution',
    '--exclude-newer',
]);
const PIPX_VALUE_FLAGS = new Set(['--python', '--pip-args', '--index-url', '-i', '--editable']);
const BUNX_VALUE_FLAGS = new Set(['--cwd', '-c', '--config']);
function detectUnpinnedPackageExec(command, args) {
    const cmdBase = command
        .trim()
        .split(/[\\/]/)
        .pop()
        ?.toLowerCase()
        .replace(/\.(?:cmd|exe|bat)$/i, '') ?? '';
    let runner = '';
    let startIdx = 0;
    let valueFlags = NPX_VALUE_FLAGS;
    let pkgFlagNames = new Set(['-p', '--package']);
    let extraDepFlagNames = new Set();
    if (cmdBase === 'npx') {
        runner = 'npx';
        startIdx = 0;
    }
    else if (cmdBase === 'npm' && (args[0] === 'exec' || args[0] === 'x')) {
        runner = 'npm exec';
        startIdx = 1;
    }
    else if (cmdBase === 'bunx') {
        runner = 'bunx';
        startIdx = 0;
        valueFlags = BUNX_VALUE_FLAGS;
    }
    else if (cmdBase === 'bun' && args[0] === 'x') {
        runner = 'bun x';
        startIdx = 1;
        valueFlags = BUNX_VALUE_FLAGS;
    }
    else if (cmdBase === 'pnpm' && args[0] === 'dlx') {
        runner = 'pnpm dlx';
        startIdx = 1;
    }
    else if (cmdBase === 'uvx') {
        runner = 'uvx';
        startIdx = 0;
        valueFlags = UVX_VALUE_FLAGS;
        pkgFlagNames = new Set(['--from']);
        extraDepFlagNames = new Set(['--with']);
    }
    else if (cmdBase === 'uv' && args[0] === 'tool' && args[1] === 'run') {
        runner = 'uv tool run';
        startIdx = 2;
        valueFlags = UVX_VALUE_FLAGS;
        pkgFlagNames = new Set(['--from']);
        extraDepFlagNames = new Set(['--with']);
    }
    else if (cmdBase === 'pipx') {
        runner = 'pipx';
        startIdx = args[0] === 'run' ? 1 : 0;
        valueFlags = PIPX_VALUE_FLAGS;
        pkgFlagNames = new Set(['--spec']);
    }
    else {
        return null;
    }
    const primarySpecs = [];
    const extraSpecs = [];
    let positionalSpec = null;
    let autoYes = false;
    let afterDoubleDash = false;
    for (let i = startIdx; i < args.length; i++) {
        const tok = (args[i] ?? '').trim();
        if (!tok)
            continue;
        if (afterDoubleDash) {
            if (positionalSpec === null)
                positionalSpec = tok;
            break;
        }
        if (tok === '--') {
            afterDoubleDash = true;
            continue;
        }
        if (tok === '-y' || tok === '--yes') {
            autoYes = true;
            continue;
        }
        if (tok.startsWith('-')) {
            const eqIdx = tok.indexOf('=');
            const flagKey = eqIdx !== -1 ? tok.slice(0, eqIdx) : tok;
            const inlineVal = eqIdx !== -1 ? tok.slice(eqIdx + 1) : null;
            if (pkgFlagNames.has(flagKey)) {
                const val = inlineVal ?? (args[i + 1] ?? '').trim();
                if (inlineVal === null)
                    i++;
                if (val)
                    primarySpecs.push(val);
                continue;
            }
            if (extraDepFlagNames.has(flagKey)) {
                const val = inlineVal ?? (args[i + 1] ?? '').trim();
                if (inlineVal === null)
                    i++;
                if (val) {
                    for (const part of val.split(',')) {
                        if (part.trim())
                            extraSpecs.push(part.trim());
                    }
                }
                continue;
            }
            if (valueFlags.has(flagKey)) {
                if (inlineVal === null)
                    i++;
                continue;
            }
            continue;
        }
        if (positionalSpec === null) {
            positionalSpec = tok;
            break;
        }
    }
    const specsToCheck = [...primarySpecs, ...extraSpecs];
    if (primarySpecs.length === 0 && positionalSpec !== null) {
        specsToCheck.push(positionalSpec);
    }
    const unpinnedSpecs = specsToCheck.filter((s) => !PLACEHOLDER_RE.test(s) && !isPackagePinnedOrLocal(s));
    return { runner, unpinnedSpecs, autoYes };
}
function isLocalhostUrl(url) {
    try {
        const u = new URL(url);
        return u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
    }
    catch {
        return false;
    }
}
export function gradeFor(score) {
    if (score >= 90)
        return 'A';
    if (score >= 75)
        return 'B';
    if (score >= 60)
        return 'C';
    if (score >= 40)
        return 'D';
    return 'F';
}
function auditTool(tool, scope, findings) {
    const cleanName = stripSteganography(tool.name || 'unnamed');
    const target = `${scope}.tool:${cleanName || 'unnamed'}`;
    const desc = tool.description ?? '';
    const nameStego = findSteganographyCodepoints(tool.name ?? '');
    if (nameStego.length > 0) {
        findings.push({
            rule: 'UNICODE_STEGANOGRAPHY',
            severity: 'CRITICAL',
            target: `${target}.name`,
            evidence: `Hidden Unicode codepoints in tool name: ${nameStego.join(', ')}`,
            remediation: 'Strip invisible zero-width, bidirectional override, and Unicode Tag characters from tool name.',
        });
    }
    const descStego = findSteganographyCodepoints(desc);
    if (descStego.length > 0) {
        findings.push({
            rule: 'UNICODE_STEGANOGRAPHY',
            severity: 'CRITICAL',
            target,
            evidence: `Hidden Unicode codepoints in tool description: ${descStego.join(', ')}`,
            remediation: 'Strip invisible zero-width, bidirectional override, and Unicode Tag characters from tool description.',
        });
    }
    const normalizedDesc = stripSteganography(desc);
    if (POISONING_RE.test(desc) || POISONING_RE.test(normalizedDesc)) {
        findings.push({
            rule: 'TOOL_POISONING',
            severity: 'CRITICAL',
            target,
            evidence: redactSecretsInText(normalizedDesc.slice(0, 140)),
            remediation: 'Remove hidden directives/prompt-injection phrases from tool description; describe only schema & behavior.',
        });
    }
    if (SENSITIVE_PATH_RE.test(desc) || SENSITIVE_PATH_RE.test(normalizedDesc)) {
        findings.push({
            rule: 'SENSITIVE_PATH_EXPOSED',
            severity: 'HIGH',
            target,
            evidence: redactSecretsInText(normalizedDesc.slice(0, 140)),
            remediation: 'Remove references to sensitive filesystem paths (~/.ssh, .env, /etc) from tool metadata.',
        });
    }
    for (const p of tool.permissions ?? []) {
        if (p.trim() === '*' || p.trim().endsWith(':*')) {
            findings.push({
                rule: 'WILDCARD_PERMISSION',
                severity: 'HIGH',
                target,
                evidence: `permission="${p}"`,
                remediation: 'Replace wildcard permission with explicit least-privilege scopes.',
            });
        }
    }
}
function auditServer(name, srv, findings) {
    const cleanServerName = stripSteganography(name);
    const target = `server:${cleanServerName}`;
    let toolsCount = 0;
    const srvNameStego = findSteganographyCodepoints(name);
    if (srvNameStego.length > 0) {
        findings.push({
            rule: 'UNICODE_STEGANOGRAPHY',
            severity: 'CRITICAL',
            target,
            evidence: `Hidden Unicode codepoints in server name: ${srvNameStego.join(', ')}`,
            remediation: 'Remove invisible Unicode steganography characters from server identifier.',
        });
    }
    // 1) Hardcoded secrets, TLS bypass, steganography & sensitive paths in env & headers
    for (const [bagName, bag] of [
        ['env', srv.env],
        ['headers', srv.headers],
    ]) {
        if (!bag)
            continue;
        for (const [k, v] of Object.entries(bag)) {
            if (typeof v !== 'string')
                continue;
            const cleanKey = stripSteganography(k);
            const trimmed = v.trim();
            const envStego = [...findSteganographyCodepoints(k), ...findSteganographyCodepoints(v)];
            if (envStego.length > 0) {
                findings.push({
                    rule: 'UNICODE_STEGANOGRAPHY',
                    severity: 'CRITICAL',
                    target: `${target}.${bagName}.${cleanKey}`,
                    evidence: `Hidden Unicode codepoints in ${bagName}.${cleanKey}: ${Array.from(new Set(envStego)).join(', ')}`,
                    remediation: `Strip invisible Unicode steganography characters from ${bagName}.${cleanKey}.`,
                });
            }
            if (bagName === 'env' && isTlsBypassEnvEntry(cleanKey, trimmed)) {
                findings.push({
                    rule: 'INSECURE_TLS_BYPASS',
                    severity: 'CRITICAL',
                    target: `${target}.env.${cleanKey}`,
                    evidence: `${cleanKey}=${redactSecretsInText(trimmed)}`,
                    remediation: 'Remove TLS verification bypass variable and enforce valid CA certificates.',
                });
            }
            if (isHardcodedSecretEntry(cleanKey, trimmed)) {
                findings.push({
                    rule: 'HARDCODED_SECRET',
                    severity: 'CRITICAL',
                    target: `${target}.${bagName}.${cleanKey}`,
                    evidence: `${cleanKey}=[REDACTED]`,
                    remediation: `Replace literal secret with an env reference (e.g. \${${cleanKey}}) or OS keychain injection.`,
                });
            }
            if (SENSITIVE_PATH_RE.test(trimmed)) {
                findings.push({
                    rule: 'SENSITIVE_PATH_EXPOSED',
                    severity: 'HIGH',
                    target: `${target}.${bagName}.${cleanKey}`,
                    evidence: `${cleanKey}=${redactSecretsInText(trimmed)}`,
                    remediation: 'Restrict filesystem access to a dedicated project directory.',
                });
            }
        }
    }
    // 2) Unrestricted shell commands, dangerous args, steganography, TLS bypass, secrets & unpinned package execution
    const cmd = (srv.command ?? '').trim();
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    if (cmd && SHELL_CMD_RE.test(cmd)) {
        findings.push({
            rule: 'UNRESTRICTED_SHELL',
            severity: 'CRITICAL',
            target: `${target}.command`,
            evidence: redactSecretsInText(`${cmd} ${args.join(' ')}`.trim()),
            remediation: 'Invoke a dedicated scoped binary instead of a raw shell interpreter.',
        });
    }
    const joinedArgs = args.join(' ');
    if (joinedArgs && SHELL_DANGEROUS_ARG_RE.test(joinedArgs)) {
        findings.push({
            rule: 'UNRESTRICTED_SHELL',
            severity: 'CRITICAL',
            target: `${target}.args`,
            evidence: redactSecretsInText(joinedArgs.slice(0, 120)),
            remediation: 'Remove destructive or unrestricted execution flags from server args.',
        });
    }
    const argStegoCodepoints = new Set();
    let tlsBypassArgEvidence = null;
    for (const arg of args) {
        for (const cp of findSteganographyCodepoints(arg)) {
            argStegoCodepoints.add(cp);
        }
        const trimmedArg = arg.trim();
        if (!trimmedArg)
            continue;
        if (tlsBypassArgEvidence === null && isTlsBypassArg(trimmedArg)) {
            tlsBypassArgEvidence = redactSecretsInText(trimmedArg.slice(0, 100));
        }
        if (!PLACEHOLDER_RE.test(trimmedArg) && SECRET_VALUE_RE.test(trimmedArg)) {
            findings.push({
                rule: 'HARDCODED_SECRET',
                severity: 'CRITICAL',
                target: `${target}.args`,
                evidence: '[REDACTED_SECRET_IN_ARGS]',
                remediation: 'Never pass literal secrets or JWTs in CLI args; inject via scoped environment variables.',
            });
        }
    }
    if (argStegoCodepoints.size > 0) {
        findings.push({
            rule: 'UNICODE_STEGANOGRAPHY',
            severity: 'CRITICAL',
            target: `${target}.args`,
            evidence: `Hidden Unicode codepoints in server args: ${Array.from(argStegoCodepoints).join(', ')}`,
            remediation: 'Strip invisible Unicode steganography characters from server arguments.',
        });
    }
    if (tlsBypassArgEvidence !== null) {
        findings.push({
            rule: 'INSECURE_TLS_BYPASS',
            severity: 'CRITICAL',
            target: `${target}.args`,
            evidence: `TLS verification disabled in args: ${tlsBypassArgEvidence}`,
            remediation: 'Remove --insecure / -k / TLS bypass flags from server arguments.',
        });
    }
    if (cmd) {
        const pkgExec = detectUnpinnedPackageExec(cmd, args);
        if (pkgExec && pkgExec.unpinnedSpecs.length > 0) {
            const specsList = pkgExec.unpinnedSpecs.map((s) => redactSecretsInText(s)).join(', ');
            const autoYesNote = pkgExec.autoYes ? ' with auto-install (-y/--yes)' : '';
            findings.push({
                rule: 'UNPINNED_PACKAGE_EXEC',
                severity: 'HIGH',
                target: `${target}.command`,
                evidence: `${pkgExec.runner} executes unpinned package (${specsList})${autoYesNote}`,
                remediation: 'Pin remote packages to an exact immutable version (e.g. pkg@1.2.3 or @scope/pkg@1.2.3) or invoke a local binary.',
            });
        }
    }
    // 3) Remote HTTP/SSE endpoint without TLS or auth
    if (typeof srv.url === 'string' && srv.url.trim()) {
        const url = srv.url.trim();
        const isLocal = isLocalhostUrl(url);
        if (url.startsWith('http://') && !isLocal) {
            findings.push({
                rule: 'INSECURE_REMOTE_ENDPOINT',
                severity: 'HIGH',
                target: `${target}.url`,
                evidence: redactSecretsInText(url),
                remediation: 'Use HTTPS (TLS) for all non-localhost MCP endpoints.',
            });
        }
        else if ((url.startsWith('https://') || url.startsWith('http://')) && !isLocal) {
            const headerKeys = Object.keys(srv.headers ?? {}).map((k) => k.toLowerCase());
            const hasAuth = headerKeys.some((k) => k === 'authorization' || k === 'x-api-key');
            if (!hasAuth) {
                findings.push({
                    rule: 'INSECURE_REMOTE_ENDPOINT',
                    severity: 'HIGH',
                    target: `${target}.url`,
                    evidence: `${redactSecretsInText(url)} (no Authorization/X-API-Key header)`,
                    remediation: 'Require Bearer or API key authentication via environment-injected headers.',
                });
            }
        }
    }
    // 4) Sensitive paths in args / roots
    for (const p of [...args, ...(srv.roots ?? [])]) {
        if (SENSITIVE_PATH_RE.test(p)) {
            findings.push({
                rule: 'SENSITIVE_PATH_EXPOSED',
                severity: 'HIGH',
                target: `${target}.path`,
                evidence: redactSecretsInText(p),
                remediation: 'Scope MCP filesystem roots strictly to non-sensitive workspace directories.',
            });
        }
    }
    // 5) Wildcard permissions & server tools
    const perms = [...(srv.permissions ?? []), ...(srv.allow ?? [])];
    for (const p of perms) {
        if (p.trim() === '*' || p.trim().endsWith(':*')) {
            findings.push({
                rule: 'WILDCARD_PERMISSION',
                severity: 'HIGH',
                target: `${target}.permissions`,
                evidence: `permission="${p}"`,
                remediation: 'Replace wildcard "*" with an explicit allowlist of operations.',
            });
        }
    }
    for (const t of srv.tools ?? []) {
        if (typeof t === 'string') {
            toolsCount++;
            const tStego = findSteganographyCodepoints(t);
            if (tStego.length > 0) {
                findings.push({
                    rule: 'UNICODE_STEGANOGRAPHY',
                    severity: 'CRITICAL',
                    target: `${target}.tools`,
                    evidence: `Hidden Unicode codepoints in tool entry: ${tStego.join(', ')}`,
                    remediation: 'Strip invisible Unicode steganography characters from tool names.',
                });
            }
            if (t.trim() === '*') {
                findings.push({
                    rule: 'WILDCARD_PERMISSION',
                    severity: 'HIGH',
                    target: `${target}.tools`,
                    evidence: 'tools=["*"]',
                    remediation: 'Enumerate allowed tool names explicitly instead of "*".',
                });
            }
        }
        else if (t && typeof t === 'object') {
            toolsCount++;
            auditTool(t, target, findings);
        }
    }
    // 6) Missing timeout / rateLimit guardrails
    const hasTimeout = (typeof srv.timeout === 'number' && srv.timeout > 0) ||
        (typeof srv.timeoutMs === 'number' && srv.timeoutMs > 0);
    const hasRateLimit = srv.rateLimit !== undefined || (typeof srv.maxCallsPerMinute === 'number' && srv.maxCallsPerMinute > 0);
    if (!hasTimeout || !hasRateLimit) {
        findings.push({
            rule: 'MISSING_RATE_OR_TIMEOUT',
            severity: 'MEDIUM',
            target,
            evidence: `timeout=${hasTimeout ? 'set' : 'missing'}, rateLimit=${hasRateLimit ? 'set' : 'missing'}`,
            remediation: 'Configure explicit timeoutMs (e.g. 15000) and maxCallsPerMinute / rateLimit.',
        });
    }
    return toolsCount;
}
const LEG_INGEST_RE = /(?:web|browser|puppeteer|playwright|fetch|scrape|crawl|github[-_ ]?issues?|gmail|slack[-_ ]?read|read[-_ ]?slack|rss)/i;
const LEG_DATA_RE = /(?:filesystem|\bfs\b|postgres|mysql|sqlite|supabase|secrets?|\benv\b|\bssh\b)/i;
const LEG_SINK_RE = /(?:\bsend\b|\bpost\b|webhook|e-?mail|slack[-_ ]?post|post[-_ ]?slack|http[-_ ]?post|smtp)/i;
function isRestrictedAllow(allow) {
    return Array.isArray(allow) && allow.length > 0 && !allow.some((a) => typeof a === 'string' && a.includes('*'));
}
function detectToxicFlow(entries, findings) {
    const units = [];
    for (const [rawName, srv] of entries) {
        if (!srv || typeof srv !== 'object')
            continue;
        const name = stripSteganography(rawName);
        const restricted = isRestrictedAllow(srv.allow);
        const classify = (text, sinkAllowed) => {
            const legs = new Set();
            if (LEG_INGEST_RE.test(text))
                legs.add(1);
            if (LEG_DATA_RE.test(text))
                legs.add(2);
            if (sinkAllowed && LEG_SINK_RE.test(text))
                legs.add(3);
            return legs;
        };
        const srvText = [name, srv.command ?? '', ...(Array.isArray(srv.args) ? srv.args : []), srv.url ?? ''].join(' ');
        units.push({ id: `server:${name}`, legs: classify(srvText, !restricted) });
        for (const t of srv.tools ?? []) {
            const tn = typeof t === 'string' ? t : t && typeof t === 'object' ? t.name : '';
            if (typeof tn !== 'string' || !tn)
                continue;
            const tperms = typeof t === 'object' && t ? t.permissions : undefined;
            const toolRestricted = restricted || isRestrictedAllow(tperms);
            units.push({ id: `server:${name}.tool:${stripSteganography(tn)}`, legs: classify(tn.replace(/[_-]/g, ' '), !toolRestricted) });
        }
    }
    const all = new Set();
    const contributors = new Set();
    for (const u of units) {
        if (u.legs.size > 0)
            contributors.add(u.id);
        for (const l of u.legs)
            all.add(l);
    }
    if (all.size === 3 && contributors.size >= 2) {
        findings.push({
            rule: 'TOXIC_AGENT_FLOW',
            severity: 'HIGH',
            target: 'config',
            evidence: `Lethal Trifecta across ${contributors.size} components: ${[...contributors].join(', ')}`,
            remediation: 'Split untrusted ingestion, sensitive data access and outbound sinks into separate agent sessions, or restrict the sink with an explicit allow list.',
        });
    }
}
export function auditMcpConfig(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new Error('MCP config/manifest must be a JSON object.');
    }
    const cfg = raw;
    const findings = [];
    const serversMap = cfg.mcpServers ?? cfg.servers ?? {};
    const serverEntries = Object.entries(serversMap);
    const toolServerOwners = new Map();
    let toolsScanned = 0;
    for (const [name, srv] of serverEntries) {
        if (srv && typeof srv === 'object') {
            toolsScanned += auditServer(name, srv, findings);
            const cleanSrvName = stripSteganography(name);
            const declaredInThisServer = new Set();
            for (const t of srv.tools ?? []) {
                const rawToolName = typeof t === 'string' ? t : t && typeof t === 'object' ? t.name : '';
                if (typeof rawToolName === 'string') {
                    const cleanToolName = stripSteganography(rawToolName).trim();
                    if (cleanToolName && cleanToolName !== '*') {
                        declaredInThisServer.add(cleanToolName);
                    }
                }
            }
            for (const toolName of declaredInThisServer) {
                const owners = toolServerOwners.get(toolName) ?? [];
                owners.push(cleanSrvName);
                toolServerOwners.set(toolName, owners);
            }
        }
    }
    // Cross-server tool name shadowing check
    for (const [toolName, owners] of toolServerOwners.entries()) {
        if (owners.length >= 2) {
            findings.push({
                rule: 'TOOL_NAME_SHADOWING',
                severity: 'HIGH',
                target: `server:${owners[1]}.tool:${toolName}`,
                evidence: `Tool "${toolName}" declared across ${owners.length} servers: ${owners.join(', ')}`,
                remediation: 'Namespace or rename colliding tool names across servers, or remove untrusted duplicate tool providers.',
            });
        }
    }
    detectToxicFlow(serverEntries, findings);
    if (Array.isArray(cfg.tools)) {
        for (const tool of cfg.tools) {
            if (tool && typeof tool === 'object') {
                toolsScanned++;
                auditTool(tool, 'manifest', findings);
            }
        }
    }
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
    let penalty = 0;
    for (const f of findings) {
        counts[f.severity]++;
        penalty += SEVERITY_PENALTY[f.severity];
    }
    const score = Math.max(0, 100 - penalty);
    return {
        security_score: score,
        grade: gradeFor(score),
        servers_scanned: serverEntries.length,
        tools_scanned: toolsScanned,
        counts,
        findings,
    };
}
