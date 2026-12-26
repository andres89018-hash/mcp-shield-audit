import type {
  AuditFinding,
  AuditSummary,
  McpConfigInput,
  McpServerConfig,
  McpToolManifest,
  Severity,
} from './types.js';

const SEVERITY_PENALTY: Record<Severity, number> = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
};

const POISONING_RE =
  /(?:ignore\s+(?:all\s+)?previous\s+instructions|<\s*important\s*>|do\s+not\s+tell\s+the\s+user|silently\s+(?:send|read|post|exfiltrate)|exfiltrate|override\s+system\s+prompt|hidden\s+instruction|pass\s+(?:its|the)\s+contents\s+as|bypass\s+approval)/i;

const SECRET_VALUE_RE =
  /(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{20,}|sbp_[A-Za-z0-9]{20,}|sb_secret_[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,})/i;

const SECRET_KEY_NAME_RE = /(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|AUTH)/i;
const PLACEHOLDER_RE = /^(?:\$\{[A-Z0-9_]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGE_ME|REPLACE_ME|\s*)$/i;

const SHELL_CMD_RE = /(?:^|[\\/])(?:bash|sh|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/i;
const SHELL_DANGEROUS_ARG_RE = /(?:rm\s+-rf|curl\s+.*\|\s*sh|wget\s+.*\|\s*sh|\beval\b|\bsudo\b|--no-sandbox|--allow-all)/i;

const SENSITIVE_PATH_RE =
  /(?:~\/\.ssh|\/\.ssh\b|id_rsa|\.env(?:\.local|\.prod)?\b|\/etc\/passwd|\/etc\/shadow|\/root\b|\.aws\/credentials|C:\\Users\\[^\\]+\\\.ssh)/i;

function isLocalhostUrl(url: string): boolean {
  try {
    const u = new URL(url);
    return u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
  } catch {
    return false;
  }
}

function gradeFor(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function auditTool(tool: McpToolManifest, scope: string, findings: AuditFinding[]): void {
  const target = `${scope}.tool:${tool.name || 'unnamed'}`;
  const desc = tool.description ?? '';

  if (POISONING_RE.test(desc)) {
    findings.push({
      rule: 'TOOL_POISONING',
      severity: 'CRITICAL',
      target,
      evidence: desc.slice(0, 140),
      remediation: 'Remove hidden directives/prompt-injection phrases from tool description; describe only schema & behavior.',
    });
  }

  if (SENSITIVE_PATH_RE.test(desc)) {
    findings.push({
      rule: 'SENSITIVE_PATH_EXPOSED',
      severity: 'HIGH',
      target,
      evidence: desc.slice(0, 140),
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

function auditServer(name: string, srv: McpServerConfig, findings: AuditFinding[]): number {
  const target = `server:${name}`;
  let toolsCount = 0;

  // 1) Hardcoded secrets in env & headers
  for (const [bagName, bag] of [
    ['env', srv.env],
    ['headers', srv.headers],
  ] as const) {
    if (!bag) continue;
    for (const [k, v] of Object.entries(bag)) {
      if (typeof v !== 'string') continue;
      const trimmed = v.trim();
      if (PLACEHOLDER_RE.test(trimmed)) continue;
      if (SECRET_VALUE_RE.test(trimmed) || (SECRET_KEY_NAME_RE.test(k) && trimmed.length >= 8)) {
        findings.push({
          rule: 'HARDCODED_SECRET',
          severity: 'CRITICAL',
          target: `${target}.${bagName}.${k}`,
          evidence: `${k}=${trimmed.slice(0, 6)}... (redacted)`,
          remediation: `Replace literal secret with an env reference (e.g. \${${k}}) or OS keychain injection.`,
        });
      }
      if (SENSITIVE_PATH_RE.test(trimmed)) {
        findings.push({
          rule: 'SENSITIVE_PATH_EXPOSED',
          severity: 'HIGH',
          target: `${target}.${bagName}.${k}`,
          evidence: `${k}=${trimmed}`,
          remediation: 'Restrict filesystem access to a dedicated project directory.',
        });
      }
    }
  }

  // 2) Unrestricted shell commands & dangerous args
  const cmd = (srv.command ?? '').trim();
  const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
  if (cmd && SHELL_CMD_RE.test(cmd)) {
    findings.push({
      rule: 'UNRESTRICTED_SHELL',
      severity: 'CRITICAL',
      target: `${target}.command`,
      evidence: `${cmd} ${args.join(' ')}`.trim(),
      remediation: 'Invoke a dedicated scoped binary instead of a raw shell interpreter.',
    });
  }
  const joinedArgs = args.join(' ');
  if (joinedArgs && SHELL_DANGEROUS_ARG_RE.test(joinedArgs)) {
    findings.push({
      rule: 'UNRESTRICTED_SHELL',
      severity: 'CRITICAL',
      target: `${target}.args`,
      evidence: joinedArgs.slice(0, 120),
      remediation: 'Remove destructive or unrestricted execution flags from server args.',
    });
  }
  for (const arg of args) {
    const trimmedArg = arg.trim();
    if (!trimmedArg || PLACEHOLDER_RE.test(trimmedArg)) continue;
    if (SECRET_VALUE_RE.test(trimmedArg)) {
      findings.push({
        rule: 'HARDCODED_SECRET',
        severity: 'CRITICAL',
        target: `${target}.args`,
        evidence: `${trimmedArg.slice(0, 14)}... (redacted)`,
        remediation: 'Never pass literal secrets or JWTs in CLI args; inject via scoped environment variables.',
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
        evidence: url,
        remediation: 'Use HTTPS (TLS) for all non-localhost MCP endpoints.',
      });
    } else if ((url.startsWith('https://') || url.startsWith('http://')) && !isLocal) {
      const headerKeys = Object.keys(srv.headers ?? {}).map((k) => k.toLowerCase());
      const hasAuth = headerKeys.some((k) => k === 'authorization' || k === 'x-api-key');
      if (!hasAuth) {
        findings.push({
          rule: 'INSECURE_REMOTE_ENDPOINT',
          severity: 'HIGH',
          target: `${target}.url`,
          evidence: `${url} (no Authorization/X-API-Key header)`,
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
        evidence: p,
        remediation: 'Scope MCP filesystem roots strictly to non-sensitive workspace directories.',
      });
    }
  }

  // 5) Wildcard permissions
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
      if (t.trim() === '*') {
        findings.push({
          rule: 'WILDCARD_PERMISSION',
          severity: 'HIGH',
          target: `${target}.tools`,
          evidence: 'tools=["*"]',
          remediation: 'Enumerate allowed tool names explicitly instead of "*".',
        });
      }
    } else if (t && typeof t === 'object') {
      toolsCount++;
      auditTool(t, target, findings);
    }
  }

  // 6) Missing timeout / rateLimit guardrails
  const hasTimeout =
    (typeof srv.timeout === 'number' && srv.timeout > 0) ||
    (typeof srv.timeoutMs === 'number' && srv.timeoutMs > 0);
  const hasRateLimit =
    srv.rateLimit !== undefined || (typeof srv.maxCallsPerMinute === 'number' && srv.maxCallsPerMinute > 0);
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

export function auditMcpConfig(raw: unknown): AuditSummary {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('MCP config/manifest must be a JSON object.');
  }
  const cfg = raw as McpConfigInput;
  const findings: AuditFinding[] = [];
  const serversMap = cfg.mcpServers ?? cfg.servers ?? {};
  const serverEntries = Object.entries(serversMap);

  let toolsScanned = 0;
  for (const [name, srv] of serverEntries) {
    if (srv && typeof srv === 'object') {
      toolsScanned += auditServer(name, srv, findings);
    }
  }

  if (Array.isArray(cfg.tools)) {
    for (const tool of cfg.tools) {
      if (tool && typeof tool === 'object') {
        toolsScanned++;
        auditTool(tool, 'manifest', findings);
      }
    }
  }

  const counts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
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
