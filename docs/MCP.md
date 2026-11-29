# MCP server

Moved from the README.

`ghidrust mcp` runs a stdio MCP server (JSON-RPC over stdin and stdout). There is no network port. Build the CLI first, then register the absolute path of the binary.

**Claude Code**

```bash
claude mcp add ghidrust -- /path/to/Ghidrust/target/release/ghidrust mcp
```

or in `.mcp.json`:

```json
{
  "mcpServers": {
    "ghidrust": {
      "command": "/path/to/Ghidrust/target/release/ghidrust",
      "args": ["mcp"]
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.ghidrust]
command = "/path/to/Ghidrust/target/release/ghidrust"
args = ["mcp"]
```

On Windows use the path to `ghidrust.exe` with forward slashes. Restart the client after editing the configuration, then call the `server_info` tool to confirm the server is running the binary you built. Tools include `load`, `analyze`, `disassemble`, `decompile`, `get_xrefs_to`, `list_strings`, `list_imports`, `read_bytes`, `process_*`, `net_*` and `il2cpp_*`; the client lists them through `tools/list`.
