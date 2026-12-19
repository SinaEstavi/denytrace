import { test } from "node:test";
import assert from "node:assert/strict";
import { diffPolicies } from "../dist/index.js";
import { claude, codex, gemini, mcp, settings } from "./helpers.mjs";

const classes = (a, b) => diffPolicies(a, b).classifications;
const server = value => ({ [mcp]: { mcpServers: { example: value } } });
test("mixed PR preserves expansions and restrictions in one field and across files", () => {
  const old = { ...settings({ allow: ["Read"], deny: ["Bash"] }), [codex]: "sandbox_mode='workspace-write'" };
  const next = { ...settings({ allow: ["Edit"] }), [codex]: "sandbox_mode='read-only'" };
  const r = diffPolicies(old, next);
  assert.deepEqual(new Set(r.classifications), new Set(["restriction", "escalation"]));
  assert.equal(r.escalation, true);
  assert.equal(r.changes.length, 4);
});
test("rule widening and narrowing respect polarity and word boundaries", () => {
  for (const [small, big] of [["Bash(git status)", "Bash(git:*)"], ["Read(./dir/file)", "Read(./dir/**)"],
    ["Bash(git:*)", "Bash"], ["Bash(npm run test)", "Bash(npm run *)"]]) {
    for (const kind of ["allow", "deny", "ask"]) {
      const a = settings({ [kind]: [small] }), b = settings({ [kind]: [big] });
      assert.deepEqual(classes(a, b), [kind === "allow" ? "escalation" : "restriction"]);
      assert.deepEqual(classes(b, a), [kind === "allow" ? "restriction" : "escalation"]);
    }
  }
});
test("incomparable glob changes and unsupported settings are unknown in strict mode", () => {
  const before = settings({ allow: ["Read(./one/**)"] }), after = settings({ allow: ["Read(./two/**)"] });
  for (const [a, b] of [[before, after], [{}, { [gemini]: { futureSecurity: true } }], [{}, { [codex]: "[[profiles]]" }]]) {
    assert.deepEqual(classes(a, b), ["unknown"]);
    assert.equal(diffPolicies(a, b).strictFailure, false);
    assert.equal(diffPolicies(a, b, { strict: true }).strictFailure, true);
  }
});
test("whitespace, comments, key order and rule-set order are neutral", () => {
  const a = { ...settings({ allow: ["Read", "Edit"], deny: ["Bash"] }), [codex]: "sandbox_mode='read-only'\napproval_policy='untrusted'" };
  const b = { [claude]: '{"permissions": { "deny": ["Bash"], /*comment*/ "allow":["Edit","Read"], }}',
    [codex]: 'approval_policy = "untrusted" # comment\n sandbox_mode = "read-only"' };
  assert.deepEqual(classes(a, b), ["neutral"]);
});
test("all adjacent mode steps in both directions", () => {
  for (const [field, modes] of Object.entries({
    defaultMode: ["plan", "default", "acceptEdits", "bypassPermissions"],
    approval_policy: ["untrusted", "on-request", "on-failure", "never"],
    sandbox_mode: ["read-only", "workspace-write", "danger-full-access"],
  })) {
    const make = s => field === "defaultMode" ? settings({ defaultMode: s }) : { [codex]: field + "='" + s + "'" };
    for (let i = 1; i < modes.length; i++) {
      const a = make(modes[i - 1]), b = make(modes[i]);
      assert.deepEqual(classes(a, b), ["escalation"]);
      assert.deepEqual(classes(b, a), ["restriction"]);
    }
  }
});
test("root expansion, network access and automatic approval/trust", () => {
  for (const [a, b] of [
    [settings({ additionalDirectories: ["/a/b"] }), settings({ additionalDirectories: ["/a"] })],
    [{}, { [codex]: "[sandbox_workspace_write]\nwritable_roots=['docs']" }],
    [{}, { [codex]: "sandbox_workspace_write.network_access=true" }],
    [{}, { [claude]: { enableAllProjectMcpServers: true } }],
    [{}, { [gemini]: { tools: { autoAccept: true } } }], [{}, { [gemini]: { yolo: true } }],
    [server({ trust: false }), server({ trust: true })],
  ]) {
    assert.deepEqual(classes(a, b), ["escalation"]);
    assert.deepEqual(classes(b, a), ["restriction"]);
  }
});
test("MCP server identity, changed launch, tool expansion and removed disabled tool", () => {
  for (const [a, b] of [[{}, server({ command: "node" })], [server({ command: "a" }), server({ command: "b" })],
    [server({ args: ["a", "b"] }), server({ args: ["b", "a"] })],
    [server({ enabledTools: ["a"] }), server({ enabledTools: ["a", "b"] })],
    [server({ disabledTools: ["a"] }), server({ disabledTools: [] })]]) assert.deepEqual(classes(a, b), ["escalation"]);
});
test("distinct equal-length protected values are compared before redaction", () => {
  for (const field of ["hooks", "apiKeyHelper", "env"]) {
    const make = value => ({ [claude]: { [field]: field === "apiKeyHelper" ? value : { kind: value } } });
    const r = diffPolicies(make("opaque-a"), make("opaque-b"));
    assert.equal(r.escalation, true);
    assert.doesNotMatch(JSON.stringify(r), /opaque-/);
  }
});
