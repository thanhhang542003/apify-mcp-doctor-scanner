# MCP Security & Token Budget Scanner

Audits Model Context Protocol (MCP) configuration files (`.mcp.json`, `claude_desktop_config.json`, `opencode.json`, Cursor/VS Code MCP configs) statically with zero arbitrary code execution.

## Checks Performed
- Hardcoded API keys, tokens, and high-entropy secret patterns in `env` and URLs
- Dangerous shell command wrappers (`bash -c`, `sh -c`, `cmd /c`) and unpinned `npx`/`uvx` packages
- Plaintext HTTP remote endpoints and tool-poisoning metadata patterns
- Estimated context window token tax across configured MCP servers

## Attribution & License
Maintained by `ToanHangDev` (`thanhhang542003`). Released under the MIT License.
