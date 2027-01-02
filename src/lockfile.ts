import { createHash } from 'node:crypto';
import type {
  LockDrift,
  LockVerificationResult,
  McpConfigInput,
  McpLockfile,
  McpServerConfig,
  McpToolManifest,
} from './types.js';

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(v ?? null);
}

function sha(v: unknown): string {
  return createHash('sha256').update(canonical(v), 'utf8').digest('hex');
}

function strs(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

function scopesOf(perms: unknown, allow?: unknown): string[] {
  return [...new Set([...strs(perms).map((p) => `p:${p}`), ...strs(allow).map((a) => `a:${a}`)])].sort();
}

function commandPart(s: McpServerConfig) {
  return { command: s.command ?? null, args: s.args ?? [], url: s.url ?? null };
}

function collect(config: McpConfigInput) {
  const servers: McpLockfile['servers'] = {};
  const tools: McpLockfile['tools'] = {};
  const addTool = (key: string, t: McpToolManifest) => {
    tools[key] = {
      sha256: sha({ name: t.name, description: t.description ?? null, permissions: t.permissions ?? [] }),
      descriptionSha256: sha(t.description ?? null),
      permissionsSha256: sha([...strs(t.permissions)].sort()),
      scopes: scopesOf(t.permissions),
    };
  };
  const map = config.mcpServers ?? config.servers ?? {};
  for (const name of Object.keys(map).sort()) {
    const s = map[name];
    if (!s || typeof s !== 'object') continue;
    servers[name] = {
      sha256: sha({ ...commandPart(s), permissions: s.permissions ?? [], allow: s.allow ?? [] }),
      commandSha256: sha(commandPart(s)),
      permissionsSha256: sha(scopesOf(s.permissions, s.allow)),
      scopes: scopesOf(s.permissions, s.allow),
    };
    for (const t of s.tools ?? []) {
      const tool: McpToolManifest = typeof t === 'string' ? { name: t } : t;
      if (tool && typeof tool.name === 'string') addTool(`${name}::${tool.name}`, tool);
    }
  }
  for (const t of Array.isArray(config.tools) ? config.tools : []) {
    if (t && typeof t.name === 'string') addTool(`manifest::${t.name}`, t);
  }
  return { servers, tools };
}

export function createMcpLockfile(config: McpConfigInput): McpLockfile {
  const { servers, tools } = collect(config);
  return { schemaVersion: '2.2.0', configSha256: sha({ servers, tools }), servers, tools };
}

export function verifyMcpLockfile(config: McpConfigInput, lockfile: McpLockfile): LockVerificationResult {
  const cur = collect(config);
  const drifts: LockDrift[] = [];
  const lockServers = lockfile.servers ?? {};
  const lockTools = lockfile.tools ?? {};

  for (const [name, s] of Object.entries(cur.servers)) {
    const old = lockServers[name];
    if (!old) {
      drifts.push({ type: 'UNAPPROVED_SERVER_ADDED', target: `server:${name}`, detail: 'Server not present in lockfile.' });
      continue;
    }
    if (old.commandSha256 !== s.commandSha256) {
      drifts.push({ type: 'SERVER_COMMAND_MUTATED', target: `server:${name}`, detail: 'command/args/url hash changed.' });
    }
    const added = s.scopes.filter((x) => !(old.scopes ?? []).includes(x));
    if (added.length > 0) {
      drifts.push({ type: 'PERMISSION_ESCALATED', target: `server:${name}`, detail: `New scopes: ${added.join(', ')}` });
    }
  }
  for (const [key, t] of Object.entries(cur.tools)) {
    const old = lockTools[key];
    if (!old) {
      drifts.push({ type: 'UNAPPROVED_TOOL_ADDED', target: `tool:${key}`, detail: 'Tool not present in lockfile.' });
      continue;
    }
    if (old.descriptionSha256 !== t.descriptionSha256) {
      drifts.push({ type: 'TOOL_DESCRIPTION_MUTATED', target: `tool:${key}`, detail: 'Tool description hash changed (possible rug pull).' });
    }
    const added = t.scopes.filter((x) => !(old.scopes ?? []).includes(x));
    if (added.length > 0) {
      drifts.push({ type: 'PERMISSION_ESCALATED', target: `tool:${key}`, detail: `New scopes: ${added.join(', ')}` });
    }
  }
  return { ok: drifts.length === 0, driftCount: drifts.length, drifts };
}
