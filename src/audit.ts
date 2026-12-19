import { coverage, loc, parse, redactedMap, type Doc, type Source } from "./config.js";
import { check, mask, meta, object, pointer, safe, strings, type AuditOptions, type Dict, type Finding, type Location } from "./types.js";

export const RULES = {
  DT001: ["high", "A command-prefix denial leaves wrapper use unresolved.", "Require approval for general shell access and constrain wrappers independently."],
  DT002: ["high", "The allowed command family can run arbitrary code.", "Replace broad command families with reviewed, specific operations."],
  DT003: ["high", "A wildcard can absorb extra options or arguments.", "Use a fixed argument list or require approval for variable options."],
  DT004: ["high", "A file-tool denial does not constrain a separate shell grant.", "Apply equivalent file boundaries across tools and isolate sensitive files."],
  DT005: ["medium", "Path scope is ambiguous. Symlinks are not resolved statically.", "Choose an explicit base and remove parent components."],
  DT006: ["high", "Declared settings reduce confirmation or isolation.", "Use scoped writes and explicit approvals."],
  DT007: ["medium", "A server-wide grant references an interpreter or an unpinned launcher.", "Pin the reviewed package and allow specific tools only."],
  DT008: ["high", "A project execution setting references a local file.", "Move execution to a reviewed, immutable location."],
  DT009: ["high", "A project environment key can redirect traffic or change runtime behavior.", "Keep endpoint, proxy and runtime options in a trusted scope."],
  DT010: ["medium", "The declared write scope may extend beyond the project.", "List only required, narrow directories."],
  DT011: ["medium", "Project servers or tools are automatically trusted.", "Review individual servers and require tool confirmation."],
  DT012: ["info", "This declaration is unmodeled or only partially understood.", "Review the original configuration with the target harness."],
} as const;
type Id = keyof typeof RULES;
const arbitrary = /^(?:(?:python[\d.]*|node|bun|deno|ruby|perl|sh|bash|zsh)(?:\s+-(?:[ce]|-eval)\b.*)?|npx|bunx|npm run|(?:pnpm|yarn)(?: run)?|make|git)$/i;
const readers = /^(?:cat|head|tail|less|more|grep|rg|base64|node|python\d*|perl|sed|awk|cp)(?: |:|$)/;
const writers = /^(?:tee|sed|awk|echo|printf|cp|mv|rm|touch|node|python\d*|perl)(?: |:|$)/;
function command(rule: string) { return /^(?:Bash|run_shell_command)(?:\((.*)\))?$/.exec(rule)?.[1] ??
  (rule === "Bash" || rule === "run_shell_command" || rule === "*" ? "*" : ""); }
function launchRisk(server: Dict) {
  const bin = String(server.command ?? "").split(/[/\\]/).at(-1)!.split(" ")[0]!;
  if (/^(?:sh|bash|zsh|node|python[\d.]*|ruby|deno|perl|pwsh|cmd)(?:\.exe)?$/i.test(bin)) return true;
  return /^npx(?:\.cmd)?$/.test(bin) && (!strings(server.args) ||
    !/@\d+\.\d+\.\d+$/.test(server.args.find(s => !s.startsWith("-")) ?? ""));
}
function local(value: unknown, helper: boolean): boolean {
  if (typeof value === "string") return helper && (
    /\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|PROJECT_ROOT|PWD)\b/.test(value) ||
    /(?:^|[\s"'])(?:[\w.-]+[/\\]|[^\s"'/][^\s"']*\.(?:sh|js|mjs|py|ts)\b)/.test(value));
  return object(value) || Array.isArray(value) ? Object.entries(value).some(([key, item]) =>
    local(item, helper || key === "command")) : false;
}
function inventory(doc: Doc, name: string, server: Dict) {
  const address = server.url ?? server.httpUrl;
  let endpoint: string | undefined;
  if (typeof address === "string") {
    try {
      const url = new URL(address);
      endpoint = /^https?:$/.test(url.protocol) ? safe(url.origin) : mask(address);
    } catch { endpoint = mask(address); }
  }
  const cmd = server.command;
  const transport = server.type ?? server.transport ?? (address ? "http" : "stdio");
  const toolNames = (v: unknown) => strings(v) ? v.map(safe) : undefined;
  return {
    file: doc.file, name: safe(name), transport: typeof transport === "string" ? safe(transport) : "unknown",
    command: typeof cmd === "string" ? (/^[\w./\\-]+$/.test(cmd) ? safe(cmd) : mask(cmd)) : undefined,
    endpoint, args: Array.isArray(server.args) ? server.args.map(mask) : [],
    headers: redactedMap(server.headers ?? server.http_headers), env: redactedMap(server.env),
    enabledTools: toolNames(server.enabled_tools ?? server.enabledTools ?? server.includeTools),
    disabledTools: toolNames(server.disabled_tools ?? server.disabledTools ?? server.excludeTools),
    autoApprove: toolNames(server.autoApprove), trust: server.trust, enabled: server.enabled, disabled: server.disabled,
  };
}
export function auditPolicies(source: Source, options: AuditOptions = {}) {
  const weight = { error: 4, high: 3, medium: 2, low: 1, info: 0 };
  check(options.failOn === undefined || ["high", "medium", "low"].includes(options.failOn), "Invalid threshold");
  const docs = parse(source);
  const findings: Finding[] = [];
  function add(id: Id, at: Location, rule: string) {
    const [severity, why, fix] = RULES[id];
    findings.push({ id, severity, file: at.file, line: at.line, pointer: at.pointer, rule: safe(rule),
      why, fix, basis: id === "DT012" ? "unknown" : "conditional" });
  }
  const servers = docs.flatMap(d => [...d.servers].map(([name, value]) => inventory(d, name, value)));
  const risky = new Set(docs.flatMap(d => [...d.servers].filter(([, v]) => launchRisk(v)).map(([key]) => key)));
  const settings: Dict[] = [];
  for (const doc of docs) {
    const project = !doc.file.startsWith("@");
    const peers = docs.filter(d => d.harness === doc.harness).flatMap(d => d.fields.filter(f => f.server === undefined));
    const list = (kind: string) => peers.flatMap(f => f.kind === kind && strings(f.value) ? f.value.map(command).filter(Boolean) : []);
    const grants = list("allow");
    const guard = [...list("ask"), ...list("deny")];
    const permits = (re: RegExp) => grants.some(s => s === "*" || re.test(s));
    const guarded = guard.includes("*") || ["env", "command", "exec", "nice", "nohup", "timeout", "xargs",
      "find", "sudo", "bash", "sh", "zsh", "eval", "source"].every(s => guard.includes(s + ":*") || guard.includes(s + " *"));
    if (doc.partial) add("DT012", { ...loc(doc, ""), line: doc.partial }, "unmodeled source");
    if (doc.data.approval_policy === "never" && doc.data.sandbox_mode === "danger-full-access")
      add("DT006", loc(doc, "/sandbox_mode"), "danger-full-access + never");
    for (const f of doc.fields) {
      const v = f.value;
      if (f.kind === "unknown") add("DT012", f, "unmodeled setting");
      if (v === "bypassPermissions" && f.field === "defaultMode" || v === true && ["autoAccept", "yolo"].includes(f.field))
        add("DT006", f, f.field);
      if (v === true && ["enableAllProjectMcpServers", "trust"].includes(f.field) || f.field === "autoApprove" && strings(v) && v.length)
        add("DT011", f, f.field);
      if (f.kind === "env" || f.kind === "headers") {
        if (f.server === undefined) settings.push({ file: doc.file, [f.field]: redactedMap(v) });
        if (project && f.kind === "env" && object(v)) for (const k of Object.keys(v)) {
          if (/(?:_BASE_URL|_PROXY|^NODE_OPTIONS)$/i.test(k)) add("DT009", loc(doc, pointer(f.path, k)), k);
        }
      }
      if (f.server !== undefined) continue;
      if (["hooks", "apiKeyHelper"].includes(f.field)) {
        settings.push({ file: doc.file, [f.field]: mask(v) });
        if (project && local(v, f.field === "apiKeyHelper" || typeof v === "string")) add("DT008", f, f.field);
      }
      if (!strings(v) || !["allow", "deny", "ask", "roots", "core"].includes(f.kind)) continue;
      for (const [i, rule] of v.entries()) {
        const at = loc(doc, pointer(f.path, i)), cmd = command(rule);
        if (f.kind === "roots") {
          if (/^(?:~|\/$)|(?:^|[/\\])\.\.(?:[/\\]|$)/.test(rule)) add("DT010", at, rule);
          continue;
        }
        if (f.kind === "deny") {
          if (cmd && cmd !== "*" && !guarded) add("DT001", at, rule);
          if ((/^Read\(/.test(rule) && permits(readers)) || (/^(?:Edit|Write)\(/.test(rule) && permits(writers)))
            add("DT004", at, rule);
        }
        if (f.kind === "allow") {
          if (cmd === "*" || /[ :]\*$/.test(cmd) && arbitrary.test(cmd.slice(0, -2))) add("DT002", at, rule);
          if (/\*.+/.test(cmd) || / -\S*\*/.test(cmd) && !cmd.endsWith(":*")) add("DT003", at, rule);
          const server = /^mcp__(.+?)(?:__\*)?$/.exec(rule)?.[1];
          if (server && risky.has(server)) add("DT007", at, rule);
        }
        if (/^(Read|Edit|Write)\(/.test(rule) && (rule.includes("..") || !/\((?:\.\/|\/\/|~\/)/.test(rule)))
          add("DT005", at, rule);
      }
    }
  }
  const failed = options.failOn !== undefined && findings.some(f => weight[f.severity] >= weight[options.failOn!]);
  return { ...meta, findings, servers, settings, files: coverage(docs), failed };
}
export type AuditReport = ReturnType<typeof auditPolicies>;
