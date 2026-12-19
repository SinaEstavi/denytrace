import { check, fileCap, mask, object, paths, pointer, rulesDir, safe, strings, totalCap,
  type ConfigMap, type Dict, type Harness, type Location, type Parsed } from "./types.js";
import { json } from "./json.js";
import { toml } from "./toml.js";

export const orders = {
  defaultMode: ["plan", "default", "acceptEdits", "bypassPermissions"],
  approval_policy: ["untrusted", "on-request", "on-failure", "never"],
  sandbox_mode: ["read-only", "workspace-write", "danger-full-access"],
};
type Kind = "allow" | "deny" | "ask" | "roots" | "core" | "mode" | "flag" | "negative" | "server"
  | "execution" | "env" | "headers" | "tools" | "disabled" | "unknown" | "sandbox";
export type Field = Location & { path: string; kind: Kind; field: string; value: unknown; server?: string };
export interface Doc extends Parsed {
  file: string; harness: Harness | "inventory"; fields: Field[]; servers: Map<string, Dict>;
}
const sources = new WeakMap<LoadedConfigs, Doc[]>();
export class LoadedConfigs {
  readonly files: string[];
  constructor(configs: ConfigMap) {
    this.files = Object.keys(configs);
    sources.set(this, parseMap(configs, true));
  }
}
export type Source = ConfigMap | LoadedConfigs;
export function configPath(file: string) {
  return paths.some(p => p === file) || /^\.codex\/rules\/[^/\\\x00-\x1f]+$/.test(file) && !file.endsWith("/..") && !file.endsWith("/.");
}
export function loc(doc: Doc, path: string): Location {
  return { file: doc.file, line: doc.lines.get(path) ?? 1, pointer: safe(path) };
}
const claude: Record<string, Kind> = {
  allow: "allow", deny: "deny", ask: "ask", defaultMode: "mode", additionalDirectories: "roots",
};
const codex: Record<string, Kind> = { approval_policy: "mode", sandbox_mode: "mode" };
const gemini: Record<string, Kind> = {
  core: "core", allowed: "allow", exclude: "deny", sandbox: "sandbox", autoAccept: "flag", yolo: "flag",
};
const serverFields: Record<string, Kind> = {
  command: "execution", args: "execution", url: "execution", httpUrl: "execution", type: "execution",
  transport: "execution", cwd: "execution", env: "env", headers: "headers", http_headers: "headers",
  enabled: "flag", disabled: "negative", trust: "flag", autoApprove: "allow",
  enabled_tools: "tools", enabledTools: "tools", includeTools: "tools",
  disabled_tools: "disabled", disabledTools: "disabled", excludeTools: "disabled",
};
function describe(doc: Doc) {
  const { harness, data } = doc;
  function add(kind: Kind, field: string, path: string, value: unknown, server?: string) {
    if (["allow", "ask", "deny", "roots", "core", "tools", "disabled"].includes(kind)) {
      check(strings(value) && value.every(s => s.trim()), "Invalid rule list in " + doc.file);
    }
    if (kind === "env" || kind === "headers") check(object(value), "Expected key map in " + doc.file);
    if (kind === "flag" || kind === "negative") check(typeof value === "boolean", "Invalid boolean in " + doc.file);
    if (kind === "mode" && !orders[field as keyof typeof orders].some(s => s === value)) kind = "unknown";
    if (kind === "sandbox" && typeof value !== "boolean") kind = "unknown";
    if (field === "args") check(strings(value), "Invalid server arguments");
    if (field === "command" || field === "url" || field === "httpUrl") check(typeof value === "string", "Invalid server address");
    doc.fields.push({ ...loc(doc, path), path, kind, field, value, ...(server === undefined ? {} : { server }) });
  }
  function group(value: unknown, path: string, schema: Record<string, Kind>, server?: string) {
    check(object(value), "Expected settings table in " + doc.file);
    for (const [key, item] of Object.entries(value)) {
      const known = Object.hasOwn(schema, key);
      add(known ? schema[key]! : "unknown", known ? key : "unmodeled", pointer(path, key), item, server);
    }
  }
  for (const [key, value] of Object.entries(data)) {
    const path = pointer("", key);
    if (key === (harness === "codex" ? "mcp_servers" : "mcpServers")) {
      check(object(value), "Invalid MCP inventory");
      for (const [name, server] of Object.entries(value)) {
        check(object(server) && name.trim() && name.length <= 256, "Invalid MCP server");
        doc.servers.set(name, server);
        const at = pointer(path, name);
        add("server", key, at, true, name);
        group(server, at, serverFields, name);
      }
    } else if (key === "permissions" && harness === "claude") group(value, path, claude);
    else if (key === "sandbox_workspace_write" && harness === "codex")
      group(value, path, { network_access: "flag", writable_roots: "roots" });
    else if (key === "tools" && harness === "gemini") group(value, path, gemini);
    else if (key === "env" || key === "headers") add(key, key, path, value);
    else if (key === "hooks" || key === "apiKeyHelper") add("execution", key, path, value);
    else if (harness === "claude" && key === "enableAllProjectMcpServers") add("flag", key, path, value);
    else if (harness === "gemini" && ["sandbox", "yolo", "autoAccept"].includes(key)) add(gemini[key]!, key, path, value);
    else if (harness === "codex" && Object.hasOwn(codex, key)) add("mode", key, path, value);
    else if (!["$schema", "theme", "model"].includes(key)) add("unknown", "unmodeled", path, value);
  }
}
function serialize(value: Dict) {
  let budget = fileCap;
  const walk = (v: unknown, depth: number) => {
    check((budget -= typeof v === "string" ? v.length + 2 : 1) >= 0, "Configuration byte limit exceeded");
    if (v && typeof v === "object") {
      check(depth < 64, "Configuration depth exceeds limit");
      for (const child of Object.values(v)) walk(child, depth + 1);
    }
    else check(v === null || ["string", "number", "boolean"].includes(typeof v));
  };
  walk(value, 0);
  return JSON.stringify(value);
}
export function parse(source: Source, selected?: Harness): Doc[] {
  if (source instanceof LoadedConfigs) {
    const docs = sources.get(source);
    check(docs, "Invalid snapshot");
    return selected ? docs.filter(d => d.harness === selected) : docs;
  }
  return parseMap(source, false, selected);
}
function parseMap(configs: ConfigMap, loaded: boolean, selected?: Harness): Doc[] {
  check(object(configs), "Expected config map");
  const docs: Doc[] = [];
  let bytes = 0, count = 0;
  for (const [label, value] of Object.entries(configs)) {
    const file = loaded ? label.replace(/^@(user|managed)\//, "") : label;
    check(configPath(file), "Unsupported config path");
    const rules = file.startsWith(rulesDir + "/");
    const harness = file.startsWith(".claude/") ? "claude" : file.startsWith(".codex/") ? "codex"
      : file.startsWith(".gemini/") ? "gemini" : "inventory";
    check(typeof value === "string" || object(value), "Invalid config content");
    const raw = typeof value === "string" ? value : serialize(value);
    const size = Buffer.byteLength(raw);
    check(size <= fileCap && (bytes += size) <= totalCap, "Configuration byte limit exceeded");
    if (selected && harness !== selected) continue;
    const name = rules ? rulesDir + "/*" : label;
    const parsed = rules ? { data: {}, lines: new Map<string, number>(), partial: 1 }
      : harness === "codex" && typeof value === "string" ? toml(raw, name) : json(raw, name);
    const doc: Doc = { file: name, harness, ...parsed, fields: [], servers: new Map() };
    describe(doc);
    if (doc.partial) count++;
    for (const field of doc.fields) {
      const v = field.value;
      count += Array.isArray(v) ? Math.max(1, v.length) : object(v) ? Math.max(1, Object.keys(v).length) : 1;
    }
    check(count <= 4096, "Configuration rule limit exceeded");
    docs.push(doc);
  }
  return docs;
}
export function coverage(docs: Doc[]) {
  return docs.map(d => ({ file: d.file, status: d.partial || d.fields.some(f => f.kind === "unknown") ? "partial" : "complete" }));
}
export function redactedMap(value: unknown) {
  return object(value) ? Object.fromEntries(Object.entries(value).map(([k, v]) => [safe(k), mask(v)])) : {};
}
