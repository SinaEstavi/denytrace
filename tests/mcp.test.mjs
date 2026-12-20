import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { auditPolicies, diffPolicies, explainPolicy, formatText, formatSarif, loadProjectConfigs } from "../dist/index.js";
import { claude, cli, fixture, query, save, temp } from "./helpers.mjs";

const canary = fixture("canary");
const frame = (id, method, params) => JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\r\n";
const init = frame(1, "initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "fixture", version: "1" } });
const call = (id, name, args) => frame(id, "tools/call", { name: "denytrace_" + name, arguments: args });
const clean = value => assert.doesNotMatch(typeof value === "string" ? value : JSON.stringify(value), /CANARY_|user:|ghp_|sk-CANARY/);
async function exchange(...chunks) {
  const child = spawn(process.execPath, ["--permission", "--allow-fs-read=./dist", "dist/cli.js", "--mcp"], { timeout: 10000 });
  let stdout = "", stderr = "";
  child.stdout.setEncoding("utf8").on("data", chunk => { stdout += chunk; });
  child.stderr.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
  const closed = once(child, "close");
  for (const chunk of chunks) {
    if (!child.stdin.write(chunk)) await once(child.stdin, "drain");
    if (chunks.length > 1) await delay(10);
  }
  child.stdin.end();
  const [code] = await closed;
  assert.equal(code, 0, stderr);
  clean(stdout + stderr);
  return stdout.trimEnd().split("\n").map(line => {
    const r = JSON.parse(line);
    assert.equal(r.jsonrpc, "2.0");
    return r;
  });
}
test("stdio initialization, notifications, batches and exact error codes", async () => {
  const replies = await exchange("bad\n[]\n" + frame(0, "tools/list") + init + frame(undefined, "notifications/initialized") +
    frame(2, "tools/list") + frame(3, "missing") + frame(4, "tools/call", {}) + init);
  assert.deepEqual(replies.map(r => r.error?.code ?? r.id), [-32700, -32600, -32600, 1, 2, -32601, -32602, -32600]);
  const tools = replies[4].result.tools;
  assert.deepEqual(tools.map(t => t.name), ["denytrace_explain", "denytrace_audit", "denytrace_diff"]);
  for (const tool of tools) {
    assert.equal(tool.inputSchema.additionalProperties, false);
    assert.equal(tool.annotations.readOnlyHint, true);
  }
});
test("stdio skips blank frames and still reports malformed JSON", async () => {
  const replies = await exchange("\n \t\r\n" + init + "\r\n {\n \n" + frame(2, "ping") + "\t ");
  assert.deepEqual(replies.map(r => r.error?.code ?? r.id), [1, -32700, 2]);
});
test("stdio rejects host access, extra fields, unexpected paths, wrong types", async () => {
  const calls = [
    ...["dir", "git", "--include-user", "--include-managed", "includeUser", "includeManaged"].map(k => call(2, "audit", { configs: {}, [k]: "." })),
    call(2, "audit", { configs: { "/etc/other": "" } }), call(2, "audit", { configs: { [claude]: [] } }),
    call(2, "audit", { configs: {}, failOn: "info" }), call(2, "explain", { ...query, configs: {}, harness: "other" }),
    call(2, "diff", { before: {}, after: {}, strict: 1 }), call(2, "other", {}), call(2, "diff", { before: "." }),
  ];
  const replies = await exchange(init + calls.join(""));
  assert.equal(replies.length, 1 + calls.length);
  for (const r of replies.slice(1)) assert.equal(r.error.code, -32602);
  for (const arg of ["--dir", "--include-user", "--include-managed"]) {
    const r = cli("--mcp", arg);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, "");
  }
});
test("MCP split UTF-8/CRLF, invalid bytes, EOF frame and recovery", async () => {
  const raw = Buffer.from(init + call(2, "audit", { configs: { [claude]: { env: { "é": "test" } } } }));
  const index = raw.indexOf("é") + 1;
  const r = await exchange(raw.subarray(0, index), raw.subarray(index, -1), Buffer.from([10, 0xff, 10]), frame(3, "ping").trim());
  assert.deepEqual(r.map(r => r.error?.code ?? r.id), [1, 2, -32700, 3]);
  assert.equal(r[1].result.structuredContent.settings[0].env["é"], "[redacted:4]");
});
test("oversized MCP frame is discarded once and next request survives", async () => {
  const r = await exchange(init, Buffer.alloc(8 * 1024 * 1024, 32), "more\n" + frame(2, "ping"));
  assert.deepEqual(r.map(r => r.error?.code ?? r.id), [1, -32600, 2]);
});
test("canaries across all three MCP tools and malformed config diagnostics", async () => {
  const r = await exchange(init + call(2, "explain", { configs: canary, ...query }) +
    call(3, "audit", { configs: canary, failOn: "high" }) + call(4, "diff", { before: {}, after: canary, strict: true }) +
    call(5, "audit", { configs: { [claude]: '{"env":"CANARY_ENV_SECRET_991"' } }));
  assert.equal(r[1].result.structuredContent.decision, "allow");
  assert.equal(r[2].result.structuredContent.failed, true);
  assert.equal(r[3].result.structuredContent.escalation, true);
  assert.equal(r[4].result.isError, true);
  for (const result of r.slice(1, 4).map(row => row.result)) {
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  }
});
test("P0 canaries across in-memory JSON, text, SARIF and CLI, including protected-only changes", t => {
  const root = temp(t), a = join(root, "base.json");
  save(root, canary);
  writeFileSync(a, "{}");
  const source = loadProjectConfigs(root);
  const audit = auditPolicies(source), explain = explainPolicy(source, query), diff = diffPolicies({}, source);
  for (const report of [audit, explain, diff]) { clean(report); clean(formatText(report)); }
  clean(source);
  clean(formatSarif(audit));
  assert.equal(audit.settings.find(s => s.apiKeyHelper).apiKeyHelper, "[redacted:23]");
  assert.equal(audit.servers.find(s => s.name === "remote").headers.Authorization, "[redacted:31]");
  assert.ok(audit.servers.flatMap(s => s.args).every(v => /^\[redacted:\d+\]$/.test(v)));
  const after = structuredClone(canary);
  after[".mcp.json"].mcpServers.local.args.reverse();
  const delta = diffPolicies(canary, after);
  assert.ok(delta.escalation);
  clean(delta);
  for (const args of [
    ...["json", "text", "sarif"].map(f => ["audit", "--dir", root, "--format", f]),
    ...[[], ["--json"]].flatMap(flags => [
      ["explain", "--dir", root, "--harness", "claude", "--tool", "Bash", "--input", "git status", ...flags],
      ["diff", "--before", a, "--after", root, ...flags],
    ]),
  ]) {
    const r = cli(...args);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.stdout.length);
    clean(r.stdout + r.stderr);
  }
});
test("no console.log in stdio entrypoints", () => {
  for (const f of ["cli", "mcp"]) assert.doesNotMatch(readFileSync("dist/" + f + ".js", "utf8"), /console\.log/);
});
