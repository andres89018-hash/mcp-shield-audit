import type { DiscoveryCandidate, DiscoveryReport } from './types.js';
export interface DiscoverOptions {
    paths?: string[];
    platform?: NodeJS.Platform;
    homeDir?: string;
    cwd?: string;
    env?: NodeJS.ProcessEnv;
}
export declare function getDefaultDiscoveryCandidates(options?: Omit<DiscoverOptions, 'paths'>): DiscoveryCandidate[];
export declare function discoverMcpConfigs(options?: DiscoverOptions): Promise<DiscoveryReport>;
