import type { AuditSummary, DiscoveryReport } from './types.js';
export declare function formatMarkdownReport(sourcePath: string, summary: AuditSummary): string;
export declare function formatDiscoveryMarkdown(report: DiscoveryReport): string;
export declare function formatSarifReport(sourcePath: string, summary: AuditSummary): Record<string, unknown>;
