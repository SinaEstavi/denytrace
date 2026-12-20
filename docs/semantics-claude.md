# Claude Code profile

Snapshot 2026-12-19. The harness is authoritative.

Review [settings scopes](https://code.claude.com/docs/en/settings), [permissions](https://code.claude.com/docs/en/permissions), [managed settings](https://code.claude.com/docs/en/managed-settings) and [MCP configuration](https://code.claude.com/docs/en/mcp).

Project files are `.claude/settings.json` and `.claude/settings.local.json`. The profile combines rule lists and checks deny, ask and allow in that order. Default leaves mode interpretation to Claude. Denytrace lists matching declarations and the explicit default mode with JSON pointers and one-based lines. JSONC comments and trailing commas are accepted. Duplicate decoded names are errors.

Bare tools, simple shell literals, word prefixes and a small set of path suffixes are modeled. A bare grant is conditional when ruling out a deny or ask rule for the same tool depends on approximate matching. Leading, trailing or repeated whitespace in shell input yields `unknown`.

Project inputs are relative, `//` patterns refer to absolute paths, and the profile never resolves symlinks. A gitignore-style pattern without a slash may match at any depth. For a nested path, a slashless literal can only match the same basename. With a bare `Read` grant and a `Read(.env)` denial, `config/.env` remains `unknown` and `src/app.ts` receives a conditional `allow`. Complex globs, wrappers, shell expansion and missing path context may also yield `unknown`. Treat automatic modes, hooks, managed precedence and session policy as independent review points.

The diff review order is `plan < default < acceptEdits < bypassPermissions`. This is a local gate convention. An absent mode can be inherited.

`--include-user` reads the home settings file. `--include-managed` adds `managed-settings.json` under `/Library/Application Support/ClaudeCode` on macOS, `/etc/claude-code` on Linux or `C:\Program Files\ClaudeCode` on Windows. Remote, registry, MDM and drop-in policies remain unresolved.
