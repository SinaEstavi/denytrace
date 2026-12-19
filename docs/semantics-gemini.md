# Gemini CLI profile

Snapshot 2026-12-19. The harness is authoritative.

See the [settings reference](https://geminicli.com/docs/reference/configuration/) and [MCP server guide](https://geminicli.com/docs/tools/mcp-server/).

Read `.gemini/settings.json` as JSONC with duplicate rejection. For a built-in, `tools.core` limits availability, `tools.exclude` excludes discovery, and `tools.allowed` supplies a confirmation grant. Denytrace reports a missing core member or excluded tool as a conditional denial. Simple literal shell prefixes use word boundaries. Unsupported selectors leave the decision unknown.

Boolean sandbox, `autoAccept`, `yolo` and server `trust` are separate review indicators. Recognition of an indicator does not establish that a particular CLI version accepts it. The auditor reports automatic confirmation or trust for review. Other policy engines, dynamically discovered tools and extension configuration remain unresolved.

`--include-user` reads `~/.gemini/settings.json`. Managed opt-in adds `settings.json` from `/Library/Application Support/GeminiCli` on macOS, `/etc/gemini-cli` on Linux or `C:\ProgramData\gemini-cli` on Windows. System defaults and environment path overrides remain outside this profile.
