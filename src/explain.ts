import { basename } from "node:path/posix";
import { coverage, loc, parse, type Doc, type Field, type Source } from "./config.js";
import { check, harnesses, meta, pointer, safe, strings, type Basis, type Decision, type Match, type Query } from "./types.js";

const shell = /^(?:bash|shell|shell_command|run_shell_command|exec_command|sh|zsh|powershell|terminal|run_command|shellcommand)$/i;
const wrappers = /^(?:env|command|exec|nice|nohup|timeout|xargs|sudo|eval|source|builtin|time|doas|busybox|bash|zsh|sh|dash|ksh|fish|cmd|powershell|pwsh|\.)(?:\.exe)?$/i;
function fragile(input: string) {
  const first = input.split(" ", 1)[0]!.split("/").at(-1)!;
  return /\s{2,}|^\s|\s$/.test(input) || !/^[a-zA-Z0-9_./+-][a-zA-Z0-9_./+:,@% =-]*$/.test(input)
    || input.split(" ", 1)[0]!.includes("=")
    || wrappers.test(first) || (first === "find" && / -(?:i?exec|ok)/.test(input))
    || /^(?:if|for|case|while|until|function|then|do|select|coproc)$/.test(first);
}
function pathMatch(pattern: string, input: string): boolean | undefined {
  if (/(?:^|\/)\.\.(?:\/|$)|[?[\]{}\\~]/.test(pattern) || input.split("/").includes("..")) return undefined;
  // Bare and ./ inputs are project-relative. // patterns are filesystem-rooted.
  if (input.startsWith("/") && !pattern.startsWith("//")) return undefined;
  if (pattern.startsWith("//") && !input.startsWith("/")) return undefined;
  const path = input.replace(/^\.\//, "");
  const p = pattern.replace(/^\.?\//, "");
  if (!pattern.includes("/") && path.includes("/")) {
    return p.includes("*") || basename(path) === p ? undefined : false;
  }
  if (!p.includes("*")) return p === path;
  const suffix = p.endsWith("/**") ? "**" : p.endsWith("/*") ? "*" : "";
  if (!suffix || p.slice(0, -suffix.length).includes("*")) return undefined;
  const prefix = p.slice(0, -suffix.length);
  return path.startsWith(prefix) && (suffix === "**" || !path.slice(prefix.length).includes("/"));
}

function matches(rule: string, q: Query): boolean | undefined {
  const { tool, input, harness } = q;
  const m = /^([\w.-]+)(?:\(([^()]*)\))?$/.exec(rule);
  if (!m) {
    if (rule === "*") return undefined;
    if (/^mcp__[\w.-]+__\*$/.test(rule)) return tool.startsWith(rule.slice(0, -1));
    return undefined;
  }
  if (m[1] !== tool) {
    if (m[1]!.startsWith("mcp__") && !m[1]!.slice(5).includes("__") && tool.startsWith(m[1] + "__")) return true;
    return false;
  }
  const p = m[2];
  if (p === undefined || p === "*") return true;
  if (!p) return undefined;
  if (shell.test(tool)) {
    const prefix = p.endsWith(":*") || p.endsWith(" *");
    const literal = prefix ? p.slice(0, -2) : p;
    if (fragile(literal)) return undefined;
    return input === literal || ((prefix || harness === "gemini") && input.startsWith(literal + " "));
  }
  if (harness === "claude" && /^(Read|Edit|Write)$/.test(tool)) return pathMatch(p, input);
  return undefined;
}

export function explainPolicy(source: Source, query: Query) {
  const { harness, tool, input } = query;
  check(harnesses.includes(harness) && typeof tool === "string" && !!tool.trim() && typeof input === "string"
    && input.length <= 16384 && tool.length <= 256, "Invalid explanation request");
  const docs = parse(source, harness);
  const matchedRules: Match[] = [];
  const assumptions = ["Only supplied declarations are in scope. Project-relative inputs start at the project root."];
  const unresolved = ["Managed policy, user overrides, session state and OS sandbox context may differ.",
    "Hook behavior is unresolved. No hooks were run."];
  const axes: Record<string, string | boolean | string[]> = Object.create(null);
  let uncertain = false, outside = false, conditional = false;
  function unknown(message: string) { uncertain = true; unresolved.push(message); }
  const isShell = shell.test(tool) || (harness === "codex" && tool === "exec");
  if ((isShell && fragile(input)) || /&&|[|;\x60\r\n]|\$[({]/.test(input))
    unknown("Shell fragility: compound, wrapped or unsupported syntax.");
  if (!/^[\w.-]+$/.test(tool) || /[\x00-\x1f]/.test(input)) unknown("Unsupported tool or input syntax.");
  function record(d: Doc, field: Field, text: string, index?: number) {
    const path = index === undefined ? field.path : pointer(field.path, index);
    matchedRules.push({ ...loc(d, path), rule: safe(text), category: field.field });
  }
  for (const d of docs) {
    if (d.partial) unknown("Partial or unmodeled configuration in " + d.file);
    for (const f of d.fields) {
      if (f.kind === "unknown") {
        if (!f.server || tool.startsWith("mcp__")) unknown("Unmodeled setting in " + f.file);
        continue;
      }
      if (f.server !== undefined) {
        if (f.field === "trust") axes["mcpServers." + safe(f.server) + ".trust"] = f.value === true;
        if (tool.startsWith("mcp__" + f.server + "__")) unknown("Server tool availability and trust are context dependent.");
        continue;
      }
      if (["mode", "flag", "sandbox", "roots"].includes(f.kind)) {
        const key = f.field;
        if (key in axes && d.file.startsWith("@")) unknown("Overlapping settings scopes.");
        axes[key] = strings(f.value) ? f.value.map(safe) : f.value as string | boolean;
        if (f.kind === "mode") record(d, f, String(f.value));
      } else if (strings(f.value) && ["allow", "ask", "deny", "core"].includes(f.kind)) {
        let found = false;
        for (const [index, rule] of f.value.entries()) {
          const hit = matches(rule, query);
          if (hit === undefined) unknown("Unsupported rule at " + f.file + ":" + (d.lines.get(pointer(f.path, index)) ?? 1));
          if ((f.kind === "deny" || f.kind === "ask") && rule.startsWith(tool + "(")) conditional = true;
          if (hit && rule.includes("(")) conditional = true;
          if (hit) { record(d, f, rule, index); found = true; }
        }
        if (f.kind === "core" && !found) outside = true;
      }
    }
  }
  const has = (key: string) => matchedRules.some(r => r.category === key);
  let decision: Decision = "default";
  let basis: Basis = "conditional";
  if (harness === "claude") {
    decision = has("deny") ? "deny" : has("ask") ? "ask" : has("allow") ? "allow" : "default";
    assumptions.push("All matching declarations are listed. A default decision leaves defaultMode to Claude.");
    if (decision !== "default" && !conditional) basis = "documented";
  } else if (harness === "gemini") {
    decision = has("exclude") || outside ? "deny" : has("allowed") ? "allow" : "default";
    assumptions.push("core limits built-ins. allowed describes confirmation. Trust and automatic modes are separate.");
    if (outside) unresolved.push("Tool outside the declared core list, assuming a built-in.");
  } else {
    assumptions.push("Approval policy and sandbox mode are independent. Neither grants a tool permission here.");
    unresolved.push("Command policy and project trust are outside this profile.");
  }
  if (uncertain) { decision = "unknown"; basis = "unknown"; }
  return { ...meta, harness, decision, basis, matchedRules, axes, assumptions, unresolved: [...new Set(unresolved)],
    files: coverage(docs) };
}
export type Explanation = ReturnType<typeof explainPolicy>;
