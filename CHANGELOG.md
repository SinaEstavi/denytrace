# Changelog

## 0.1.1 · 2026-12-20

- Detect wider grants from `./` rules to bare tools, command prefixes and `*` without requiring `--strict`.
- Flag parent segments with backslash separators or explicit `..` brace alternatives. Treat other backslash and brace patterns as unsupported for containment.
- Rule out slashless literal matches when a nested path has a different basename.
- Ignore blank stdio MCP frames and preserve parse errors for malformed JSON.

## 0.1.0 · 2026-12-19

- Compare supported Git revisions and offline snapshots with mixed change reporting and a strict gate.
- Explain declared Claude Code, Codex CLI and Gemini CLI settings with provenance and uncertainty.
- Audit DT001–DT012, inventory MCP servers and export text, JSON and SARIF 2.1.0.
- Provide a TypeScript library, offline demo and three caller-data-only stdio MCP tools.
