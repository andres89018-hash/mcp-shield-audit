import type { HardenResult } from './types.js';
export declare function hardenMcpConfig(raw: unknown): HardenResult;
export declare function formatHardenChangelog(sourcePath: string, result: HardenResult, options?: {
    outPath?: string;
    dryRun?: boolean;
    includePreview?: boolean;
}): string;
