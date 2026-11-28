# Security policy

## Supported versions

Ghidrust is pre-1.0. Only the latest release (or release candidate) and the current `main` branch receive fixes.

| Version | Supported |
|---------|-----------|
| Latest release or release candidate | Yes |
| `main` | Yes |
| Older versions | No |

## Reporting a vulnerability

Please report privately and do not open a public issue.

1. Go to the repository on GitHub, open the **Security** tab and choose **Report a vulnerability** (GitHub private vulnerability reporting).
2. Describe the problem, the affected command or crate, the version or commit, and a minimal reproduction. If a sample file is needed, make it as small as possible and do not include proprietary or sensitive data.

You can expect an acknowledgement and an assessment as maintainer time allows. This is a community project without a service-level agreement. Please allow reasonable time for a fix before public disclosure.

## Scope

Ghidrust is a tool that parses, analyzes and in some modes executes untrusted binaries, so please keep the following in mind.

In scope:

- Memory-safety bugs, panics that lead to unbounded memory use, or hangs when loading, decoding, analyzing or decompiling a crafted file.
- Path traversal or unintended file writes through project, batch or archive handling (for example rule archives).
- Flaws in the MCP server that allow a client to do more than its documented tools permit.

Out of scope or expected behavior:

- Analysis output being wrong or incomplete on adversarial input. Decompiler and lifter output is not a security boundary and must not be trusted for safety decisions.
- The `process` commands and MCP tools launch or attach to processes by design. Launching a malicious program runs it with your privileges.
- Live packet capture requires privileges and observes real traffic by design. The detection engine is IDS-class, not a prevention system.

Recommendations when working with untrusted samples: use a disposable VM or isolated host, do not run `process launch` on samples you do not control, run batch and tests under a memory limit (see [CONTRIBUTING.md](CONTRIBUTING.md)), and do not expose the MCP server to untrusted clients. `ghidrust mcp` speaks over stdio only and opens no network port.
