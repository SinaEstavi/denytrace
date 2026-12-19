# Scope and evidence

Profile snapshot 2026-12-19. Static Cross-Harness Agent Permission Explainer, Config-PR Escalation Gate & Defensive Fragility Auditor.

## Implementation decision

1. Checked Git plumbing, Node JSON.parse and the individual harness settings references.
2. Git compares bytes, JSON.parse discards duplicate members, and Node 22 has no built-in TOML reader. None provides a cross-file permission change report.
3. Use Git for object reads, native JSON decoding with source indexing, and a restricted TOML projection for the zero-dependency contract. Report unsupported syntax as partial.

The report describes declarations. The harness is authoritative. No runtime predictions, complete shell semantics, coverage of external policy, or proof of actual access. The rankings and audit heuristics are local review policy. A restriction in one field cannot cancel expansion in another.

See [Claude](semantics-claude.md), [Codex](semantics-codex.md), and [Gemini](semantics-gemini.md) for sources and profile limits. No incident or advisory claims. Require a verified primary-source URL here before adding any advisory identifier.
