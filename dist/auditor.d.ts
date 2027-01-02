import type { AuditSummary, RuleId, Severity } from './types.js';
export declare const SEVERITY_PENALTY: Record<Severity, number>;
export declare const RULE_DESCRIPTIONS: Record<RuleId, {
    severity: Severity;
    shortDescription: string;
}>;
export declare function redactSecretsInText(input: string): string;
export declare function findSteganographyCodepoints(input: string): string[];
export declare function stripSteganography(input: string): string;
export declare function isHardcodedSecretEntry(key: string, value: string): boolean;
export declare function isTlsBypassEnvEntry(key: string, value: string): boolean;
export declare function isPackagePinnedOrLocal(spec: string): boolean;
export declare function gradeFor(score: number): 'A' | 'B' | 'C' | 'D' | 'F';
export declare function auditMcpConfig(raw: unknown): AuditSummary;
