export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM';

export type RuleId =
  | 'TOOL_POISONING'
  | 'HARDCODED_SECRET'
  | 'UNRESTRICTED_SHELL'
  | 'INSECURE_REMOTE_ENDPOINT'
  | 'SENSITIVE_PATH_EXPOSED'
  | 'WILDCARD_PERMISSION'
  | 'MISSING_RATE_OR_TIMEOUT';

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
