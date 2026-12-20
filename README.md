# denytrace

**Static Cross-Harness Agent Permission Explainer, Config-PR Escalation Gate & Defensive Fragility Auditor.**

A PR removes a shell denial and narrows workspace writes. Should the gate pass? Denytrace reports both changes and can fail the PR on the removed denial alone. It compares declarations in Claude Code, Codex CLI, Gemini CLI and MCP configuration offline.

> The harness is authoritative. Static configuration explanation only; the target harness and OS sandbox are authoritative at runtime.

## Try the offline demo

Node.js ≥ 22.13, ESM, zero runtime dependencies. From this checkout, run `npm ci --ignore-scripts` and `npm run build`. The snippets below use the installed `denytrace` bin. In a source checkout use `node dist/cli.js` in its place.

```sh
node --permission --allow-fs-read=./dist dist/cli.js demo
node dist/cli.js demo --json
```

The synthetic demo reports these lines, among others.

```text
Diff · escalation, unknown
claude deny (conditional) · profile 2026-12-19
Audit · 2 findings
```

The added shell grant is an escalation. The Codex side lacks a baseline for two modes, so their comparison remains unknown. The Claude denial is for a separate file read. The audit flags a broad grant (DT002) and Gemini auto-accept (DT006).

## Gate a config PR

Use trusted, pinned builds of both tools in CI and supply local history for both endpoints. Run from the repository root. Keep the gate and policy outside the proposed changes.

```sh
diffveil check --base origin/main --head HEAD --no-snippets
denytrace diff origin/main..HEAD --strict --fail-on-escalation
```

With `--strict`, unresolved comparisons return 2, including partial TOML and unmodeled Codex rules. Git ≥ 2.44 is required for revision reads. The two endpoints are compared directly. Only supported config blobs are read. Git does not fetch missing history.

```sh
denytrace diff --before ./baseline --after ./proposal --strict --fail-on-escalation --json
denytrace diff --before before.json --after after.json --json
```

Each snapshot is a UTF-8 JSON object mapping project-relative paths to file text or decoded objects. Use original text for source lines and duplicate detection. Decoded objects have line 1. Treat snapshots as private configuration.

```json
{
  ".claude/settings.json": {"permissions": {"allow": ["Read(./notes/**)"]}},
  ".codex/config.toml": "approval_policy = 'on-request'\nsandbox_mode = 'read-only'"
}
```

| Result | Meaning |
| --- | --- |
| escalation | Added grant, weaker constraint, broader write scope, new server, changed execution, environment or trust |
| restriction | Removed grant, narrower scope or stronger constraint |
| neutral | No modeled change, including key order, formatting and rule list ordering |
| unknown | Unsupported field change, unresolved baseline, incomparable patterns or partial source |

`classifications` can contain multiple results. `changes` records each field with file, line and JSON pointer. A changed command or argument list requires review even when its redacted length stays the same. Ordered arguments and hooks retain order. Rule lists use set semantics. The comparator proves only simple containment and bounds pairwise work. Beyond its comparison budget it flags uncertainty and potential expansions.

## Trace a declaration

```sh
denytrace explain --harness claude --tool Bash --input "git status" --dir . --fail-on-deny --json
denytrace explain --harness codex --tool shell --input "git status" --dir .
denytrace explain --harness gemini --tool read_file --input notes.txt --dir .
```

Read `basis`, `profileVersion`, `matchedRules`, `axes`, `assumptions` and `unresolved` together. `default` leaves the result to the harness. Compound or unsupported shell input yields `unknown`. No commands, hook programs or configured servers run. No referenced files, secret stores, or environment references are resolved. Only supply synthetic or non-sensitive query inputs.

| Profile | Explicit project inputs |
| --- | --- |
| [Claude Code](docs/semantics-claude.md) | `.claude/settings.json`, `.claude/settings.local.json` |
| [Codex CLI](docs/semantics-codex.md) | `.codex/config.toml`, presence only for `.codex/rules/*` |
| [Gemini CLI](docs/semantics-gemini.md) | `.gemini/settings.json` |
| MCP inventory | `.mcp.json`, `.cursor/mcp.json` and server declarations in supported settings |

`--dir` defaults to the current directory. No parent or home config discovery. Only CLI `audit` and `explain` accept `--include-user` (home Claude settings, Codex config, Gemini settings and Cursor MCP) and `--include-managed` (the fixed system files listed in the profile docs). These add labeled declarations. Managed policy resolution, session overrides, OS isolation and the effects of hooks remain unresolved.

## Audit defensively

```sh
denytrace audit --dir . --fail-on high --format text
denytrace audit --dir . --format json
denytrace audit --dir . --format sarif > denytrace.sarif
```

| ID | Severity | Review target |
| --- | --- | --- |
| DT001 | high | Command prefix denial with incomplete shell wrapper controls |
| DT002 | high | Broad shell or interpreter grant |
| DT003 | high | Argument-spanning or option wildcard |
| DT004 | high | File-tool restriction with separate shell grants |
| DT005 | medium | Ambiguous path scope |
| DT006 | high | Reduced isolation or automatic confirmation |
| DT007 | medium | Server-wide grant with an interpreter or unpinned launcher |
| DT008 | high | Project hook or helper referencing a local file |
| DT009 | high | Endpoint, proxy or runtime environment override |
| DT010 | medium | Broad writable directory |
| DT011 | medium | Automatic MCP trust |
| DT012 | info / error | Unmodeled settings or duplicate keys |

Findings describe patterns and narrower controls. Review the original declarations before changing a policy. Output masks environment and header values, helper and hook bodies, and **all** server arguments. HTTP inventory shows the origin only. Names, paths and permission patterns may still be private. Keep reports within the appropriate trust boundary.

## Exit codes and limits

- **0** completed, no requested gate failed. By default reports are informational.
- **1** an escalation with `--fail-on-escalation`, explicit deny with `--fail-on-deny`, or findings at or above `--fail-on high|medium|low`. Information-only findings are below low.
- **2** invalid usage, duplicates, malformed input, limit, I/O or Git error, or incomplete strict diff. Takes priority over 1.

A config may occupy 256 KiB and a map 1 MiB, with depth 64 and up to 4,096 rules per side. Links and non-regular config files are rejected. Use a stable checkout. Original source, decoded objects and line indices are processed in memory. Unsupported syntax or missing external context limits what a result can establish.

## Library

```js
import { auditPolicies, diffPolicies, explainPolicy, formatSarif, formatText, loadProjectConfigs } from "denytrace"

const configs = loadProjectConfigs(".")
const report = diffPolicies({}, configs, { strict: true })
const trace = explainPolicy(configs, { harness: "claude", tool: "Read", input: "notes.txt" })
const audit = auditPolicies(configs, { failOn: "high" })
process.stdout.write(formatText(trace) + "\n")
const sarif = formatSarif(audit)
```

The functions accept config maps or opaque loaded snapshots. `diffGitConfigs(dir, "base..head", { strict: true })` reads revisions. `RULES` describes the catalog. `DenytraceError` reports invalid input. TypeScript declarations ship with the package.

## Stdio MCP and discovery

Start `denytrace --mcp`. Send newline-delimited JSON-RPC 2.0, initialize first, then use `tools/list` or `tools/call`. Frames are capped at 8 MiB. The three read-only tools work exclusively on supplied maps, with no filesystem, user, managed or Git access.

| Tool | Arguments |
| --- | --- |
| `denytrace_explain` | `configs, harness, tool, input` |
| `denytrace_audit` | `configs, failOn?` |
| `denytrace_diff` | `before, after, strict?` |

Use [SKILL.md](SKILL.md) for symptom-based routing, [agents.json](agents.json) for optional metadata, [llms.txt](llms.txt) for the reading index and the [public facts sheet](docs/public-facts-sheet.md) for claims and evidence. See [limits](docs/claims.md) and [changes](CHANGELOG.md).

---

## Companion Lab, Browser Tool & Podcast

![denytrace architecture blueprint](docs/architecture-blueprint.webp)

- **7-Asset Learning Hub (video explainer, 13-slide deck, quiz, flashcards & study guide):** [sinaestavi.com/lab/denytrace/](https://sinaestavi.com/lab/denytrace/)
- **Zero-Backend Browser Tool (static agent permission diff & auditor, strict `connect-src 'none'`):** [sinaestavi.com/lab/tools/policy-diff-visualizer/](https://sinaestavi.com/lab/tools/policy-diff-visualizer/)
- **Engineering Monograph (Paper #16):** [English](https://sinaestavi.com/lab/research/static-agent-policy-diff-and-fragility/) · [Persian (فارسی)](https://sinaestavi.com/lab/fa/research/static-agent-policy-diff-and-fragility/)
- **Podcast Deep Dive:** [English Episode #11](https://sinaestavi.com/podcast/static-agent-policy-diff-and-fragility/)
- **Standalone Agent Skill:** [sinaestavi.com/lab/skills/denytrace.md](https://sinaestavi.com/lab/skills/denytrace.md)

*by Sina Estavi · [sinaestavi.com](https://sinaestavi.com/)*
