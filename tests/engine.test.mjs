import { test } from "node:test";
import assert from "node:assert/strict";
import { auditPolicies, explainPolicy, formatSarif, RULES, DenytraceError } from "../dist/index.js";
import { claude, codex, gemini, mcp, query, settings, fixture } from "./helpers.mjs";

const golden = fixture("golden");
const ids = map => auditPolicies(map).findings.map(f => f.id);
test("Claude JSONC precedence across project and local with exact provenance", () => {
  const report = explainPolicy(golden, query);
  assert.equal(report.decision, "deny");
  assert.deepEqual(report.matchedRules.find(r => r.category === "deny"), {
    category: "deny", rule: "Bash(git status)", line: 3, pointer: "/permissions/deny/0", file: ".claude/settings.local.json",
  });
  assert.equal(report.matchedRules.find(r => r.category === "ask").line, 5);
  assert.equal(report.axes.defaultMode, "plan");
  assert.equal(report.profileVersion, "2026-12-19");
  assert.ok(["documented", "conditional"].includes(report.basis));
  assert.match(report.authorityNotice, /authoritative at runtime/);
  assert.ok(report.assumptions.length);
  assert.match(report.unresolved.join(" "), /managed.*hook/i);
  const shared = { [claude]: golden[claude] };
  assert.equal(explainPolicy(shared, query).decision, "ask");
  assert.equal(explainPolicy(shared, { ...query, input: "git log" }).decision, "allow");
  assert.equal(explainPolicy(shared, { ...query, input: "github" }).decision, "default");
});
test("Claude paths, block comments, URLs and line breaks", () => {
  const map = { [claude]: '{/*\\n*/ "permissions": {"deny":["Read(./data/**)"]}, "env":{"URL":"https://example.test/"}}'.replace("\\n", "\n") };
  const r = explainPolicy(map, { harness: "claude", tool: "Read", input: "data/a/b" });
  assert.equal(r.decision, "deny");
  assert.equal(r.matchedRules[0].line, 2);
});
test("compound and ambiguous shell inputs never inherit broad allow", () => {
  for (const input of ["a && b", "a || b", "a;b", "a|b", "$(x)", "\x60x\x60", "x\ny", "a" + "$" + "{IFS}b", "env a",
    "bash -c a", "sh -c a", "/bin/zsh -c a", "command a", "timeout 1 a", "xargs a", "a > b", "a\\ b", "V=x a", "'a'"]) {
    const r = explainPolicy(settings({ allow: ["Bash"] }), { ...query, input });
    assert.equal(r.decision, "unknown", input);
    assert.equal(r.basis, "unknown");
    assert.match(r.unresolved.join(" "), /fragility/);
  }
});
test("ambiguous shell spacing and slashless globs leave broad allows unresolved", () => {
  for (const [tool, deny, input] of [
    ["Bash", "Bash(rm -rf:*)", "rm  -rf build"],
    ["Bash", "Bash(rm -rf:*)", " rm -rf build"],
    ["Bash", "Bash(rm -rf:*)", "rm -rf build "],
    ["Read", "Read(*.env)", "src/app.ts"],
  ]) {
    const report = explainPolicy(settings({ allow: [tool], deny: [deny] }), { ...query, tool, input });
    assert.equal(report.decision, "unknown", input);
    assert.equal(report.basis, "unknown", input);
  }
});
test("slashless literal denies leave only matching nested basenames unresolved", () => {
  const source = settings({ allow: ["Read"], deny: ["Read(.env)"] });
  for (const [input, decision, basis] of [
    ["config/.env", "unknown", "unknown"], ["./config/.env", "unknown", "unknown"],
    ["src/app.ts", "allow", "conditional"], ["./src/app.ts", "allow", "conditional"],
    [".env", "deny", "conditional"],
  ]) {
    const report = explainPolicy(source, { ...query, tool: "Read", input });
    assert.equal(report.decision, decision, input);
    assert.equal(report.basis, basis, input);
  }
});
test("same-tool deny and ask specifier misses make a bare allow conditional", () => {
  for (const kind of ["deny", "ask"]) {
    const report = explainPolicy(settings({ allow: ["Bash"], [kind]: ["Bash(git log)"] }), query);
    assert.equal(report.decision, "allow");
    assert.equal(report.basis, "conditional");
  }
  assert.equal(explainPolicy(settings({ allow: ["Bash"], deny: ["Read(.env)"] }), query).basis, "documented");
});
test("unknown permission syntax blocks false allows", () => {
  for (const deny of [["Bash(git -C * status)"], ["Bash(malformed"]]) {
    assert.equal(explainPolicy(settings({ allow: ["Bash"], deny }), query).decision, "unknown");
  }
});
test("Codex axes, dotted keys, arrays, inline tables and inventory", () => {
  const r = explainPolicy(golden, { ...query, harness: "codex" });
  assert.equal(r.axes.approval_policy, "never");
  assert.equal(r.axes.sandbox_mode, "workspace-write");
  assert.equal(r.axes.network_access, true);
  assert.deepEqual(r.axes.writable_roots, ["./notes", "../shared"]);
  assert.equal(r.decision, "default");
  assert.equal(r.files.length, 1);
  const audit = auditPolicies(golden);
  const s = audit.servers.find(s => s.name === "docs.v2");
  assert.deepEqual(s.env, { MODE: "[redacted:7]" });
  assert.deepEqual(s.enabledTools, ["list"]);
  assert.deepEqual(s.disabledTools, ["edit"]);
  assert.equal(audit.findings.find(f => f.id === "DT010").line, 6);
  assert.ok(!ids(golden).includes("DT006"));
  assert.ok(ids({ [codex]: "approval_policy='never'\nsandbox_mode='danger-full-access'" }).includes("DT006"));
});
test("unsupported TOML or unmodeled Codex rules surface partial coverage", () => {
  for (const map of [{ [codex]: "[[profiles]]\nname = 'sample'" }, { [codex]: "when=1979-05-27" },
    { [codex]: 'body="""\\ntext\\n"""' }, { ".codex/rules/default.rules": "" }]) {
    const r = explainPolicy(map, { ...query, harness: "codex" });
    assert.equal(r.decision, "unknown");
    assert.equal(r.files[0].status, "partial");
    assert.ok(ids(map).includes("DT012"));
  }
});
test("Gemini core, allowed, exclude, sandbox and trust stay separate", () => {
  for (const [tool, decision] of [["read_file", "allow"], ["run_shell_command", "deny"], ["write_file", "deny"]]) {
    const r = explainPolicy(golden, { ...query, harness: "gemini", tool });
    assert.equal(r.decision, decision);
    assert.equal(r.axes.sandbox, true);
    assert.equal(r.axes["mcpServers.docs.trust"], true);
  }
  assert.ok(ids(golden).includes("DT011"));
  for (const rule of [{ yolo: true }, { tools: { autoAccept: true } }]) assert.ok(ids({ [gemini]: rule }).includes("DT006"));
});
test("MCP inventory preserves origins, transport, tool metadata and redacted lengths", () => {
  const rows = auditPolicies(golden).servers;
  assert.equal(rows.length, 4);
  assert.equal(rows.find(s => s.file === mcp).transport, "stdio");
  const cursor = rows.find(s => s.file === ".cursor/mcp.json");
  assert.equal(cursor.endpoint, "https://remote.example.test");
  assert.equal(cursor.transport, "sse");
  assert.deepEqual(cursor.headers, { "X-Test": "[redacted:7]" });
});
test("duplicate keys including escapes and TOML table collisions fail closed", () => {
  for (const map of [{ [claude]: '{"x":{"a":true,"\\u0061":false}}' }, { [gemini]: '{"a":1,"a":1}' },
    { [codex]: 'x=2\nx=1' }, { [codex]: 'foo={x=1,x=2}' }, { [codex]: '[mcp_servers.test]\n[mcp_servers.test]' }]) {
    assert.throws(() => auditPolicies(map), e => e instanceof DenytraceError && e.finding?.severity === "error" && e.finding.id === "DT012");
  }
  assert.throws(() => auditPolicies({ [codex]: "a=1\na=2" }), /:2$/);
});
test("DT001–DT012 and SARIF metadata", () => {
  const report = auditPolicies({
    [claude]: {
      permissions: { deny: ["Bash(tool:*)", "Read(../private)"], allow: ["Bash(git:*)", "Bash(git -C * status)", "Bash(cat:*)", "mcp__local__*"],
        defaultMode: "bypassPermissions", additionalDirectories: ["~"] },
      apiKeyHelper: "./helper", hooks: { Event: [{ hooks: [{ command: "node ./task.js" }] }] },
      env: { NODE_OPTIONS: "example" }, enableAllProjectMcpServers: true, futurePermissions: true,
    },
    [mcp]: { mcpServers: { local: { command: "npx", args: ["example@latest"] } } },
  }, { failOn: "high" });
  assert.equal(report.failed, true);
  assert.equal(Object.keys(RULES).length, 12);
  assert.deepEqual([...new Set(report.findings.map(f => f.id))].sort(), Object.keys(RULES));
  for (const f of report.findings) for (const k of ["id", "severity", "file", "line", "rule", "why", "fix", "basis"]) assert.ok(f[k]);
  const sarif = formatSarif(report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 12);
  assert.equal(sarif.runs[0].results.length, report.findings.length);
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 1);
});
test("broad interpreter family and Edit gap, precise grants stay quiet", () => {
  for (const rule of ["Bash", "Bash(*)", "Bash(bash -c:*)", "Bash(sh -c:*)", "Bash(node -e:*)",
    "Bash(python -c:*)", "Bash(perl -e:*)", "Bash(node -e *)",
    ...["python", "node", "npx", "bunx", "deno", "ruby", "perl", "sh", "bash", "npm run", "pnpm", "yarn", "make", "git"].map(s => "Bash(" + s + ":*)")])
    assert.ok(ids(settings({ allow: [rule] })).includes("DT002"), rule);
  assert.ok(ids(settings({ deny: ["Edit(./data)"], allow: ["Bash(tee:*)"] })).includes("DT004"));
  assert.deepEqual(ids(settings({ allow: ["Bash(git status)", "Read(./notes/**)"] })), []);
});
test("DT008 distinguishes absolute scripts from project references", () => {
  const findings = command => ids({ [claude]: { hooks: { Start: [{ hooks: [{ command }] }] } } });
  for (const cmd of ["/usr/local/bin/check.sh", 'node "/usr/local/bin/check.js"']) assert.deepEqual(findings(cmd), []);
  for (const cmd of ["check.sh", "/bin/sh $CLAUDE_PROJECT_DIR/check.sh", "/bin/sh $PWD/check.sh"])
    assert.deepEqual(findings(cmd), ["DT008"]);
});
test("depth, file, aggregate, path and rule limits", () => {
  const blob = " ".repeat(256 * 1024 - 2) + "{}";
  assert.doesNotThrow(() => auditPolicies({ [claude]: blob }));
  for (const map of [{ [claude]: blob + " " }, { "../settings.json": "{}" }, { [claude]: '{"v":' + "[".repeat(64) + "]".repeat(64) + "}" },
    settings({ allow: Array(4097).fill("Read") }), Object.fromEntries(Object.keys(golden).filter(k => k !== codex).map(k => [k, blob]))])
    assert.throws(() => auditPolicies(map), DenytraceError);
});

test("malformed JSONC and TOML fail without exposing source", () => {
  for (const map of [
    { [claude]: "{,}" }, { [claude]: '{"permissions":{"allow":[,]}}' }, { [gemini]: "/* open" },
    { [codex]: "approval_policy = unquoted" }, { [codex]: "sandbox_mode = [" },
    { [codex]: "approval_policy = 'never'\rhidden = true" },
  ]) assert.throws(() => auditPolicies(map), DenytraceError);
});
test("TOML nested inline tables and quoted dotted names retain identity", () => {
  const value = 'mcp_servers = { "docs.v2" = { command = "npx", args = ["a@1.2.3"], enabled = true, env = { SAMPLE = "value" } } }';
  const [s] = auditPolicies({ [codex]: value }).servers;
  assert.equal(s.name, "docs.v2");
  assert.equal(s.enabled, true);
  assert.equal(s.env.SAMPLE, "[redacted:5]");
});
test("audit distinguishes pinned and unpinned MCP grants, local execution and guarded wrappers", () => {
  const map = { ...settings({ allow: ["mcp__docs"] }), [mcp]: { mcpServers: { docs: { command: "npx", args: ["pkg@1.2.3"] } } } };
  assert.deepEqual(ids(map), []);
  map[mcp].mcpServers.docs.args = ["pkg"];
  assert.deepEqual(ids(map), ["DT007"]);
  assert.deepEqual(ids({ [claude]: { hooks: { Start: [{ hooks: [{ command: "node ./local.js" }] }] } } }), ["DT008"]);
  assert.ok(!ids(settings({ deny: ["Bash(tool:*)"], ask: ["Bash"], allow: ["Bash"] })).includes("DT001"));
});
test("selected harness ignores unrelated unmodeled declarations", () => {
  const map = { ...settings({ allow: ["Bash(git status)"] }), [gemini]: { futurePolicy: true }, ".codex/rules/custom": "" };
  const result = explainPolicy(map, query);
  assert.equal(result.decision, "allow");
  assert.deepEqual(result.files, [{ file: claude, status: "complete" }]);
});
