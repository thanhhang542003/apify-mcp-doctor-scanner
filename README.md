# MCP Security & Token Budget Scanner

Audits Model Context Protocol (MCP) configuration files (`.mcp.json`, `claude_desktop_config.json`, `opencode.json`, Cursor/VS Code MCP configs) statically with zero arbitrary code execution.

For local CLI usage, CI/CD templates, and offline compliance bundles, see the companion CLI repository: [thanhhang542003/mcp-doctor](https://github.com/thanhhang542003/mcp-doctor).

## Checks Performed
- Hardcoded API keys, tokens, and high-entropy secret patterns in `env` and URLs
- Dangerous shell command wrappers (`bash -c`, `sh -c`, `cmd /c`) and unpinned `npx`/`uvx` packages
- Plaintext HTTP remote endpoints and tool-poisoning metadata patterns
- Estimated context window token tax across configured MCP servers

## Input

Provide at least one MCP configuration source (`configJson`, `configUrls`, or `githubRepos`), or leave `runDemoIfEmpty` enabled for a sample scan:

- `configJson` (string, optional): Raw JSON or JSONC contents of `.mcp.json`, `claude_desktop_config.json`, or `opencode.json`.
- `configUrls` (string[], optional): Public raw HTTPS URLs to MCP config files.
- `githubRepos` (string[], optional): Public GitHub repositories (`owner/repo`) to inspect for `.mcp.json` or `mcp.json`.
- `runDemoIfEmpty` (boolean, default `true`): Run a sanitized built-in sample config if no inputs are supplied.

```json
{
  "githubRepos": ["modelcontextprotocol/servers"],
  "configUrls": [],
  "runDemoIfEmpty": true
}
```

## Output Format

Each scanned configuration is stored in the default dataset with the following fields:

```json
{
  "target": "demo://sample-mcp.json",
  "score": 68,
  "grade": "C",
  "serverCount": 2,
  "totalFindings": 3,
  "severityCounts": {
    "CRITICAL": 1,
    "HIGH": 1,
    "MEDIUM": 1,
    "LOW": 0,
    "INFO": 0
  },
  "estimatedTokenTax": 1840,
  "findings": [
    {
      "ruleId": "MCP001",
      "severity": "CRITICAL",
      "category": "secrets",
      "title": "Hardcoded API credential in env",
      "serverName": "example-server",
      "toolName": "",
      "remediation": "Move credential to runtime secret storage."
    }
  ],
  "scannedAt": "2026-12-15T06:00:00Z"
}
```

## Pricing

Pay per event: **`mcp-config-scanned`** charged per scanned MCP configuration target.

## Attribution & License
Maintained by `ToanHangDev` (`thanhhang542003`). Released under the MIT License.
