# MCP Security & Token Budget Scanner

**Statically audit Model Context Protocol (MCP) configuration files for hardcoded secrets, shell wrappers, unpinned `npx`/`uvx` packages, tool poisoning, and context-window token bloat — with zero code execution.**

**Pricing: `$0.0015` per scanned config (`$1.50` / 1,000 configs) — Pay-Per-Event (`mcp-config-scanned`). No subscription required.**

---

## Why Use This Actor?
Modern AI coding tools (Claude Desktop, Cursor, VS Code, Windsurf, OpenCode) load external MCP servers with full access to local files, shells, and API keys. This Actor inspects `.mcp.json`, `claude_desktop_config.json`, and `opencode.json` statically before you deploy or trust them:
- **Zero execution:** Never runs `npx`, `uvx`, or target server code.
- **Secret detection (`MCP001`):** Flags embedded OpenAI, GitHub, Slack, AWS, Google, and private keys inside `env` or `headers`.
- **Shell wrapper checks (`MCP002`):** Flags risky `bash -c`, `sh -c`, `cmd /c`, and `powershell -Command` launchers.
- **Transport & supply-chain checks (`MCP003`–`MCP004`):** Flags plaintext `http://` remote MCP endpoints and unpinned `npx`/`uvx` packages.
- **Prompt-injection / tool poisoning (`MCP005`):** Flags suspicious override instructions inside tool metadata descriptions.
- **Context token tax estimator:** Estimates token overhead and percentage of a 128k context window consumed by your MCP config.

---

## Pricing & Cost Estimate

| Volume | Event Price (`mcp-config-scanned`) | Total Cost |
| --- | --- | --- |
| 10 configs | `$0.0015` / config | **`$0.015`** |
| 100 configs | `$0.0015` / config | **`$0.15`** |
| 1,000 configs | `$0.0015` / config | **`$1.50`** |

Need **offline CI/CD SARIF gates, 2-config diff mode, and enterprise rulesets**? Check out [MCP Doctor Pro Suite](https://buy.polar.sh/polar_cl_MwFD58gTaDhruXUh4Kb9PyzT37NocV8Hxx8gG2UcjTL) (`$15` one-time).

---

## Input Example

Provide inline JSON (`configJson`), raw HTTPS URLs (`configUrls`), and/or public GitHub repositories (`githubRepos`).

```json
{
  "configJson": "{\"mcpServers\":{\"demo\":{\"command\":\"npx\",\"args\":[\"-y\",\"example-mcp-server\"]}}}",
  "configUrls": [],
  "githubRepos": ["modelcontextprotocol/servers"],
  "runDemoIfEmpty": true
}
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `configJson` | `string` | prefilled sample | Raw JSON/JSONC string containing `mcpServers`, `servers`, or `mcp` |
| `configUrls` | `string[]` | `[]` | Public raw HTTPS URLs pointing to MCP JSON files |
| `githubRepos` | `string[]` | `["modelcontextprotocol/servers"]` | Public GitHub repos (`owner/repo`) to inspect for `.mcp.json` / `mcp.json` |
| `runDemoIfEmpty` | `boolean` | `true` | Run built-in sanitized demo config when all sources are empty |

---

## Output Example

Each scanned configuration is pushed as one item in the default dataset:

```json
{
  "target": "demo:mcp.json",
  "score": 60,
  "grade": "D",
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
  "contextWindowPct128k": 1.44,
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
  "scannedAt": "2026-12-23T18:00:00Z"
}
```

---

## Use via Apify API or MCP Server

### Python (`apify-client`)
```python
from apify_client import ApifyClient

client = ApifyClient("<APIFY_TOKEN>")
run = client.actor("toanhang0504/mcp-doctor-scanner").call(run_input={
    "githubRepos": ["modelcontextprotocol/servers"],
    "runDemoIfEmpty": True,
})
for item in client.dataset(run["defaultDatasetId"]).iterate_items():
    print(item["target"], item["grade"], item["score"], item["totalFindings"])
```

### AI Agent / MCP Server Integration
Use this Actor directly as a tool from Claude Desktop, Cursor, or LangGraph via Apify's hosted MCP Server:
- URL: `https://mcp.apify.com/?actors=toanhang0504/mcp-doctor-scanner`
- Pay-per-call micro-API alternative (**Base + Solana USDC via x402**): `https://mcp-audit-x402.thanhhang542003.workers.dev/mcp` (`POST /v1/scan` at `$0.005 USDC`).

---

## License & Support
Maintained by `ToanHangDev` (`toanhang0504`). Licensed under MIT. For security gates and CI templates, upgrade to [MCP Doctor Pro Suite](https://buy.polar.sh/polar_cl_MwFD58gTaDhruXUh4Kb9PyzT37NocV8Hxx8gG2UcjTL).
