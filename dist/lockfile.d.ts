import type { LockVerificationResult, McpConfigInput, McpLockfile } from './types.js';
export declare function createMcpLockfile(config: McpConfigInput): McpLockfile;
export declare function verifyMcpLockfile(config: McpConfigInput, lockfile: McpLockfile): LockVerificationResult;
