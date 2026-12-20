import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { cli, temp } from "./helpers.mjs";

test("offline permission demo runs under one second and matches README and discovery metadata", () => {
  const start = performance.now();
  const text = execFileSync(process.execPath, ["--permission", "--allow-fs-read=./dist", "dist/cli.js", "demo"], { encoding: "utf8" });
  assert.ok(performance.now() - start < 1000);
  const readme = readFileSync("README.md", "utf8");
  for (const line of readme.split("\x60\x60\x60text\n")[1].split("\n\x60\x60\x60")[0].split("\n")) assert.ok(text.includes(line), line);
  const demo = JSON.parse(cli("demo", "--json").stdout);
  assert.deepEqual(demo.diff.classifications, ["escalation", "unknown"]);
  assert.equal(demo.explain.decision, "deny");
  assert.deepEqual(demo.audit.findings.map(f => f.id), ["DT002", "DT006"]);
  assert.ok(readme.includes("harness is authoritative"));
  assert.ok(readme.trimEnd().endsWith("by Sina Estavi · sinaestavi.com"));
  for (const file of ["claude", "codex", "gemini"]) assert.match(readFileSync("docs/semantics-" + file + ".md", "utf8"), /2026-12-19/);
  const agent = JSON.parse(readFileSync("agents.json", "utf8"));
  assert.equal(agent.version, demo.diff.version);
  assert.equal(agent.optional, true);
  assert.deepEqual(agent.mcp.tools, ["denytrace_explain", "denytrace_audit", "denytrace_diff"]);
});
test("offline pack and clean consumer run CLI and ESM with no runtime dependencies", t => {
  const root = temp(t);
  const npm = (cwd, ...args) => execFileSync("npm", [...args, "--ignore-scripts", "--offline", "--no-audit", "--no-fund",
    "--cache", join(root, "cache")], { cwd, encoding: "utf8", timeout: 20000 });
  const [pack] = JSON.parse(npm(process.cwd(), "pack", "--json", "--pack-destination", root));
  writeFileSync(join(root, "package.json"), '{"name":"consumer","private":true,"type":"module"}');
  npm(root, "install", "./" + pack.filename);
  const pkg = join(root, "node_modules/denytrace");
  const manifest = JSON.parse(readFileSync(join(pkg, "package.json")));
  assert.deepEqual(manifest.dependencies, {});
  for (const file of ["SKILL.md", "agents.json", "llms.txt", "README.md", "docs/public-facts-sheet.md", "docs/claims.md",
    "CITATION.cff", "CHANGELOG.md", "dist/index.d.ts", "dist/cli.js"]) assert.ok(existsSync(join(pkg, file)), file);
  assert.equal(execFileSync(join(root, "node_modules/.bin/denytrace"), ["--version"], { cwd: root, encoding: "utf8" }).trim(), manifest.version);
  const code = 'import * as lib from "denytrace"; if (!lib.diffPolicies({}, {".claude/settings.json":{permissions:{allow:["Read"]}}}).escalation) process.exit(1)';
  execFileSync(process.execPath, ["--input-type=module", "-e", code], { cwd: root });
});
