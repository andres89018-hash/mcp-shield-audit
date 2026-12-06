# AGENTS.md — `mcp-shield-audit`

## Spec
| Key | Value |
|---|---|
| Binary | `mcpshield` (`./dist/cli.js`), Node `>=20`, 0 runtime deps |
| License | `Apache-2.0` (`Andrés Valero`, `2026`) |
| Rules (7) | `TOOL_POISONING`, `HARDCODED_SECRET`, `UNRESTRICTED_SHELL`, `INSECURE_REMOTE_ENDPOINT`, `SENSITIVE_PATH_EXPOSED`, `WILDCARD_PERMISSION`, `MISSING_RATE_OR_TIMEOUT` |

## Files
| Path | Role |
|---|---|
| `src/types.ts` | MCP config/manifest & audit summary interfaces |
| `src/auditor.ts` | Offline 7-rule security scanner + `security_score` (0-100) |
| `src/report.ts` | Markdown report generator (`--report`) |
| `src/cli.ts` | `mcpshield audit <file> [--json] [--report out.md] [--fail-below N]` |
| `examples/` | `vulnerable-mcp.json`, `hardened-mcp.json` |
| `tests/mcpshield.test.mjs` | `node --test` suite (8+ tests) |

## Checks
```sh
npx tsc --noEmit
npm test
```
