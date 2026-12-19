import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { diffGitConfigs, loadProjectConfigs, auditPolicies, DenytraceError } from "../dist/index.js";
import { claude, query, settings, temp, save, cli, invoke } from "./helpers.mjs";

test("directory and snapshot exit gates with mixed, strict and neutral paths", t => {
  const dir = temp(t), a = join(dir, "a.json"), b = join(dir, "b.json"), c = join(dir, "c.json");
  writeFileSync(a, "{}");
  writeFileSync(b, JSON.stringify(settings({ allow: ["Read"] })));
  writeFileSync(c, JSON.stringify({ [claude]: { futureSetting: true } }));
  const diff = (from, to, ...flags) => cli("diff", "--before", from, "--after", to, "--fail-on-escalation", "--json", ...flags);
  assert.equal(diff(a, b).status, 1);
  assert.equal(diff(b, a).status, 0);
  assert.equal(diff(a, c, "--strict").status, 2);
  assert.equal(diff(a, c).status, 0);
  save(dir, settings({ allow: ["Read"] }));
  assert.deepEqual(JSON.parse(diff(dir, b).stdout).classifications, ["neutral"]);
  assert.equal(diff(a, dir).status, 1);
});
test("explicit deny, fail thresholds and parse/usage exits", t => {
  const root = temp(t);
  save(root, settings({ deny: ["Bash(git status)"], additionalDirectories: ["~"] }));
  const explain = ["explain", "--dir", root, "--harness", "claude", "--tool", query.tool, "--input", query.input];
  assert.equal(cli(...explain).status, 0);
  assert.equal(cli(...explain, "--fail-on-deny").status, 1);
  assert.equal(cli(...explain, "--bogus").status, 2);
  save(root, settings({ additionalDirectories: ["~"] }));
  assert.equal(cli("audit", "--dir", root, "--fail-on", "high").status, 0);
  assert.equal(cli("audit", "--dir", root, "--fail-on", "medium").status, 1);
  assert.equal(cli("audit", "--dir", root, "--fail-on", "invalid").status, 2);
  save(root, { [claude]: '{"env":{},"env":{}}' });
  const bad = cli("audit", "--dir", root, "--format", "sarif");
  assert.equal(bad.status, 2);
  assert.equal(JSON.parse(bad.stdout).runs[0].results[0].level, "error");
  assert.equal(cli("audit", "--dir", join(root, "missing")).status, 2);
});
test("explicit root, no hidden home scan and presence-only rule detection", t => {
  const root = temp(t), home = temp(t);
  save(home, settings({ defaultMode: "bypassPermissions" }));
  save(root, { ".codex/rules/custom.rules": "unparsed", ".env": "unparsed", "settings.json": "{" });
  const run = (...args) => JSON.parse(invoke(["audit", "--dir", root, "--json", ...args],
    { env: { ...process.env, HOME: home } }).stdout);
  assert.deepEqual(run().findings.map(f => f.id), ["DT012"]);
  assert.ok(run("--include-user").findings.some(f => f.id === "DT006"));
  const loaded = loadProjectConfigs(root);
  assert.equal(auditPolicies(loaded).findings[0].file, ".codex/rules/*");
});
test("reject symlinked root, ancestor and final file", t => {
  const root = temp(t), other = temp(t);
  save(other, settings({ allow: ["Read"] }));
  symlinkSync(other, join(root, "alias"));
  assert.throws(() => loadProjectConfigs(join(root, "alias")), DenytraceError);
  symlinkSync(join(other, ".claude"), join(root, ".claude"));
  assert.throws(() => loadProjectConfigs(root), DenytraceError);
  const third = temp(t);
  mkdirSync(join(third, ".claude"));
  symlinkSync(join(other, claude), join(third, claude));
  assert.throws(() => loadProjectConfigs(third), DenytraceError);
});

// Create synthetic objects in a temporary repository via fast-import only.
function history(t) {
  const root = temp(t);
  const git = (args, input) => execFileSync("git", args, { cwd: root, input, encoding: "utf8",
    env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } });
  git(["init", "-q", "-b", "main"]);
  function revision(mark, text, mode = "100644") {
    return ["commit refs/heads/main", "mark :" + mark, "committer Fixture <fixture@example.test> 1700000000 +0000",
      "data 4", "test", ...(mark > 1 ? ["from :" + (mark - 1)] : []),
      "M " + mode + " inline " + claude, "data " + Buffer.byteLength(text), text, ""].join("\n");
  }
  git(["fast-import", "--quiet"], revision(1, "{}") + revision(2, JSON.stringify(settings({ allow: ["Read"] })[claude]))
    + revision(3, "../other", "120000") + "done\n");
  return { root, git };
}
test("hostile Git settings, env redirects and worktree data cannot affect revision reads", t => {
  const { root, git } = history(t);
  const marker = join(root, "unexpected");
  const trap = join(root, "marker.sh");
  writeFileSync(trap, "#!/bin/sh\ntouch '" + marker + "'\n", { mode: 0o755 });
  for (const key of ["core.fsmonitor", "diff.external", "diff.test.textconv", "filter.test.clean", "core.pager"])
    git(["config", key, trap]);
  writeFileSync(join(root, ".gitattributes"), "*.json diff=test filter=test\n");
  save(root, { [claude]: "invalid worktree" });
  const r = invoke(["diff", "HEAD~2..HEAD~1", "--fail-on-escalation", "--json"], { cwd: root,
    env: { ...process.env, GIT_DIR: "/missing", GIT_EXTERNAL_DIFF: trap, GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "core.fsmonitor", GIT_CONFIG_VALUE_0: trap } });
  assert.equal(r.status, 1, r.stderr);
  assert.equal(JSON.parse(r.stdout).escalation, true);
  assert.equal(existsSync(marker), false);
  assert.deepEqual(diffGitConfigs(root, "HEAD~1..HEAD~2").classifications, ["restriction"]);
});
test("Git rejects symlink blobs, missing, ambiguous and option-like refs", t => {
  const { root } = history(t);
  for (const range of ["HEAD~1..HEAD", "missing..HEAD", "main...HEAD", "-q..HEAD", "HEAD..HEAD:other"])
    assert.throws(() => diffGitConfigs(root, range), DenytraceError);
  assert.equal(cli("diff", "missing..HEAD", "--dir", root).status, 2);
});

test("filesystem loader enforces UTF-8, per-file and aggregate byte caps", t => {
  const root = temp(t);
  save(root, { [claude]: " ".repeat(256 * 1024 + 1) });
  assert.throws(() => loadProjectConfigs(root), DenytraceError);
  writeFileSync(join(root, claude), Buffer.from([255]));
  assert.throws(() => loadProjectConfigs(root), /UTF-8/);
  save(root, Object.fromEntries([claude, ".claude/settings.local.json", ".gemini/settings.json", ".mcp.json", ".cursor/mcp.json"]
    .map(file => [file, "{}" + " ".repeat(256 * 1024 - 2)])));
  assert.throws(() => loadProjectConfigs(root), DenytraceError);
});
