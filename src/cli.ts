#!/usr/bin/env node
import { parseArgs } from "node:util";
import { auditPolicies, diffGitConfigs, diffPolicies, explainPolicy, formatSarif, formatText } from "./index.js";
import { cliConfigs, snapshot } from "./io.js";
import { serve } from "./mcp.js";
import { check, DenytraceError, harnesses, VERSION, type ConfigMap, type Harness, type Threshold } from "./types.js";

const help = [
  "denytrace diff <base>..<head> [--dir .] [--fail-on-escalation] [--strict] [--json]",
  "denytrace diff --before DIR|FILE.json --after DIR|FILE.json [--fail-on-escalation] [--strict] [--json]",
  "denytrace explain --harness claude|codex|gemini --tool TOOL --input INPUT [--dir .] [--fail-on-deny] [--json]",
  "denytrace audit [--dir .] [--fail-on high|medium|low] [--format text|json|sarif]",
  "denytrace demo [--json]", "denytrace --mcp",
  "Optional on explain and audit only · --include-user --include-managed",
].join("\n");
const write = (value: unknown) => process.stdout.write((typeof value === "string" ? value : JSON.stringify(value, null, 2)) + "\n");
function demo(asJson: boolean) {
  const before = { ".claude/settings.json": { permissions: { deny: ["Read(./private/**)"] } } };
  const after: ConfigMap = {
    ".claude/settings.json": { permissions: { ...before[".claude/settings.json"].permissions, allow: ["Bash(git:*)"] } },
    ".codex/config.toml": 'approval_policy = "on-request"\nsandbox_mode = "workspace-write"',
    ".gemini/settings.json": { tools: { autoAccept: true } },
  };
  const diff = diffPolicies(before, after);
  const explain = explainPolicy(after, { harness: "claude", tool: "Read", input: "private/example.txt" });
  const audit = auditPolicies(after);
  write(asJson ? { diff, explain, audit } : [formatText(diff), formatText(explain), formatText(audit)].join("\n\n"));
}
async function cli(args: string[]) {
  const [command, ...rest] = args;
  if (command === "--mcp") { check(!rest.length, "MCP does not accept flags"); await serve(); return 0; }
  if (command === "--help" && !rest.length) { write(help); return 0; }
  if (command === "--version" && !rest.length) { write(VERSION); return 0; }
  check(command && ["diff", "explain", "audit", "demo"].includes(command), help);
  const { values: v, positionals, tokens } = parseArgs({
    args: rest, tokens: true, allowPositionals: true, strict: true, options: {
      json: { type: "boolean" }, strict: { type: "boolean" }, "fail-on-escalation": { type: "boolean" },
      "fail-on-deny": { type: "boolean" }, "include-user": { type: "boolean" }, "include-managed": { type: "boolean" },
      dir: { type: "string" }, before: { type: "string" }, after: { type: "string" }, format: { type: "string" },
      harness: { type: "string" }, tool: { type: "string" }, input: { type: "string" }, "fail-on": { type: "string" },
    },
  });
  const allowed = ["json"];
  if (command !== "demo") allowed.push("dir");
  if (command === "audit" || command === "explain") allowed.push("include-user", "include-managed");
  if (command === "audit") allowed.push("format", "fail-on");
  if (command === "explain") allowed.push("harness", "tool", "input", "fail-on-deny");
  if (command === "diff") allowed.push("strict", "before", "after", "fail-on-escalation");
  check(Object.keys(v).every(k => allowed.includes(k)) && tokens.filter(t => t.kind === "option").length === Object.keys(v).length
    && (command === "diff" || !positionals.length) && v.dir !== "", help);
  const root = v.dir ?? ".";
  if (command === "demo") { demo(!!v.json); return 0; }
  if (command === "diff") {
    const options = { strict: !!v.strict };
    const offline = v.before !== undefined || v.after !== undefined;
    check(offline ? v.before && v.after && !v.dir && !positionals.length : positionals.length === 1, help);
    const report = offline ? diffPolicies(snapshot(v.before!), snapshot(v.after!), options)
      : diffGitConfigs(root, positionals[0]!, options);
    write(v.json ? report : formatText(report));
    return report.strictFailure ? 2 : report.escalation && v["fail-on-escalation"] ? 1 : 0;
  }
  const load = () => cliConfigs(root, !!v["include-user"], !!v["include-managed"]);
  if (command === "explain") {
    check(harnesses.some(h => h === v.harness) && v.tool && v.input !== undefined, help);
    const report = explainPolicy(load(), { harness: v.harness as Harness, tool: v.tool, input: v.input });
    write(v.json ? report : formatText(report));
    return report.decision === "deny" && v["fail-on-deny"] ? 1 : 0;
  }
  const format = v.format ?? (v.json ? "json" : "text"), failOn = v["fail-on"] as Threshold | undefined;
  check(!(v.json && v.format) && ["text", "json", "sarif"].includes(format)
    && (failOn === undefined || ["high", "medium", "low"].includes(failOn)), help);
  try {
    const report = auditPolicies(load(), failOn ? { failOn } : {});
    write(format === "sarif" ? formatSarif(report) : format === "json" ? report : formatText(report));
    return report.failed ? 1 : 0;
  } catch (e) {
    if (!(e instanceof DenytraceError && e.finding) || format === "text") throw e;
    const error = { findings: [e.finding] };
    write(format === "sarif" ? formatSarif(error) : error);
    return 2;
  }
}
try { process.exitCode = await cli(process.argv.slice(2)); }
catch (e) {
  process.stderr.write((e instanceof DenytraceError ? e.message : "Invalid arguments or input. See denytrace --help.") + "\n");
  process.exitCode = 2;
}
