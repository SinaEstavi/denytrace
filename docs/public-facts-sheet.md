# denytrace 0.1.1

Snapshot 2026-12-20 · MIT · Sina Estavi

Static Cross-Harness Agent Permission Explainer, Config-PR Escalation Gate & Defensive Fragility Auditor.

- The primary use is comparing two revisions or offline snapshots. A restriction never offsets an escalation.
- Claude Code, Codex CLI and Gemini CLI have distinct profiles. MCP inventory includes project and Cursor files.
- Node.js ≥ 22.13, zero runtime npm dependencies. Git ≥ 2.44 for revision reads. The offline demo uses synthetic data only.
- Reports use JSON, text or audit SARIF 2.1.0. Three read-only stdio tools accept caller-supplied config maps.
- The harness is authoritative. Coverage is partial for unsupported syntax and unmodeled policy sources. No enforcement, bypass testing or guarantee of safety.

Reproduce from the source checkout with `npm run typecheck`, `npm test` and `npm run demo`. The test suite includes synthetic Git history, a local package consumer, split-frame stdio checks and redaction canaries. See [claims](claims.md).
