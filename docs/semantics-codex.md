# Codex CLI profile

Snapshot 2026-12-19. The harness is authoritative.

See [config basics](https://developers.openai.com/codex/config-basic/), [configuration reference](https://developers.openai.com/codex/config-reference/) and [rules](https://developers.openai.com/codex/rules/).

The project source is `.codex/config.toml`. Approval and isolation are independent declarations. The profile returns `default` when only modes are known. It never converts `never` into a tool grant. Workspace network access and writable roots appear as separate axes. Server tables contribute to the MCP inventory.

The local diff order for approval is `untrusted < on-request < on-failure < never`. The sandbox order is `read-only < workspace-write < danger-full-access`. These are review rankings, including legacy values. They make no claim about defaults or mode availability in a given release.

The TOML subset accepts tables, dotted keys, quoted keys, simple strings, booleans, safe decimal integers, arrays and simple inline tables. Multiline strings, arrays of tables, dates, floats, unsupported escapes or unknown policy settings limit coverage. The projection stops at unsupported syntax. Treat partial results as incomplete. Duplicate assignments and malformed containers are errors.

The presence of project `.codex/rules/*` is reported as DT012 without reading rule contents. User opt-in reads `~/.codex/config.toml`. Managed opt-in reads `/etc/codex/config.toml` on Unix. Trust decisions, requirements, profiles, other rule sources and command-line overrides are unresolved.
