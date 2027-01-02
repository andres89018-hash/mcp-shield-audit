export declare const VERSION = "2.2.0";
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM';
export type RuleId = 'TOOL_POISONING' | 'HARDCODED_SECRET' | 'UNRESTRICTED_SHELL' | 'INSECURE_REMOTE_ENDPOINT' | 'SENSITIVE_PATH_EXPOSED' | 'WILDCARD_PERMISSION' | 'MISSING_RATE_OR_TIMEOUT' | 'UNICODE_STEGANOGRAPHY' | 'UNPINNED_PACKAGE_EXEC' | 'TOOL_NAME_SHADOWING' | 'INSECURE_TLS_BYPASS' | 'TOXIC_AGENT_FLOW';
export interface AuditFinding {
    rule: RuleId;
    severity: Severity;
    target: string;
    evidence: string;
    remediation: string;
}
export interface AuditSummary {
    security_score: number;
    grade: 'A' | 'B' | 'C' | 'D' | 'F';
    servers_scanned: number;
    tools_scanned: number;
    counts: Record<Severity, number>;
    findings: AuditFinding[];
}
export interface McpServerConfig {
    command?: string;
    args?: string[];
    url?: string;
    env?: Record<string, string>;
    headers?: Record<string, string>;
    permissions?: string[];
    allow?: string[];
    tools?: Array<string | McpToolManifest>;
    roots?: string[];
    timeout?: number;
    timeoutMs?: number;
    rateLimit?: unknown;
    maxCallsPerMinute?: number;
}
export interface McpToolManifest {
    name: string;
    description?: string;
    permissions?: string[];
    timeout?: number;
    timeoutMs?: number;
    rateLimit?: unknown;
}
export interface McpConfigInput {
    mcpServers?: Record<string, McpServerConfig>;
    servers?: Record<string, McpServerConfig>;
    tools?: McpToolManifest[];
}
export interface DiscoveryCandidate {
    client: string;
    path: string;
}
export interface DiscoveredConfigEntry {
    client: string;
    path: string;
    exists: boolean;
    parseError?: string;
    serverNames: string[];
    envKeysRedacted: string[];
    summary?: AuditSummary;
}
export interface DiscoveryReport {
    scanned_candidates: number;
    configs_found: number;
    total_servers: number;
    total_tools: number;
    aggregate_score: number;
    aggregate_grade: 'A' | 'B' | 'C' | 'D' | 'F';
    counts: Record<Severity, number>;
    entries: DiscoveredConfigEntry[];
}
export interface HardenChange {
    rule: RuleId;
    target: string;
    action: string;
}
export interface HardenResult {
    hardenedConfig: McpConfigInput;
    beforeSummary: AuditSummary;
    afterSummary: AuditSummary;
    autoFixed: HardenChange[];
    manualReview: AuditFinding[];
}
export interface LockEntry {
    sha256: string;
}
export interface McpLockfile {
    schemaVersion: '2.2.0';
    configSha256: string;
    servers: Record<string, {
        sha256: string;
        commandSha256: string;
        permissionsSha256: string;
        scopes: string[];
    }>;
    tools: Record<string, {
        sha256: string;
        descriptionSha256: string;
        permissionsSha256: string;
        scopes: string[];
    }>;
}
export type DriftType = 'TOOL_DESCRIPTION_MUTATED' | 'SERVER_COMMAND_MUTATED' | 'UNAPPROVED_SERVER_ADDED' | 'UNAPPROVED_TOOL_ADDED' | 'PERMISSION_ESCALATED';
export interface LockDrift {
    type: DriftType;
    target: string;
    detail: string;
}
export interface LockVerificationResult {
    ok: boolean;
    driftCount: number;
    drifts: LockDrift[];
}
