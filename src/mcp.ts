import { once } from "node:events";
import { auditPolicies } from "./audit.js";
import { configPath } from "./config.js";
import { diffPolicies } from "./diff.js";
import { explainPolicy } from "./explain.js";
import { json } from "./json.js";
import { check, DenytraceError, harnesses, object, paths, VERSION,
  type ConfigMap, type Dict, type Harness, type Threshold } from "./types.js";

const maxFrame = 8 * 1024 * 1024;
const entry = { type: ["string", "object"] };
const configs = {
  type: "object", additionalProperties: false, properties: Object.fromEntries(paths.map(path => [path, entry])),
  patternProperties: { "^\\.codex/rules/[^/\\\\]+$": entry },
};
function spec(name: string, description: string, required: string[], properties: Dict) {
  return { name, description, annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    inputSchema: { type: "object", required, properties, additionalProperties: false } };
}
const tools = [
  spec("denytrace_explain", "Explain supplied declarations for one harness.", ["configs", "harness", "tool", "input"], {
    configs, harness: { type: "string", enum: harnesses }, tool: { type: "string" }, input: { type: "string" },
  }),
  spec("denytrace_audit", "Audit supplied settings for defensive review.", ["configs"], {
    configs, failOn: { type: "string", enum: ["high", "medium", "low"] },
  }),
  spec("denytrace_diff", "Compare two supplied config maps.", ["before", "after"], {
    before: configs, after: configs, strict: { type: "boolean" },
  }),
];
function only(obj: Dict, keys: string[]) {
  check(Object.keys(obj).every(key => keys.includes(key)));
}
function configMap(v: unknown): asserts v is ConfigMap {
  check(object(v) && Object.entries(v).every(([k, value]) => configPath(k) && (typeof value === "string" || object(value))));
}
function call(params: Dict) {
  only(params, ["name", "arguments", "_meta"]);
  const spec = tools.find(item => item.name === params.name), args = params.arguments;
  check(spec && object(args));
  only(args, Object.keys(spec.inputSchema.properties));
  check(spec.inputSchema.required.every(k => Object.hasOwn(args, k)));
  let run: () => unknown;
  if (spec.name === "denytrace_diff") {
    const { before, after, strict = false } = args;
    configMap(before);
    configMap(after);
    check(typeof strict === "boolean");
    run = () => diffPolicies(before, after, { strict });
  } else {
    const { configs, tool, input, harness, failOn } = args;
    configMap(configs);
    if (spec.name === "denytrace_explain") {
      check(typeof tool === "string" && tool.trim() && typeof input === "string" && harnesses.some(h => h === harness));
      run = () => explainPolicy(configs, { harness: harness as Harness, tool, input });
    } else {
      check(failOn === undefined || ["high", "medium", "low"].some(s => s === failOn));
      run = () => auditPolicies(configs, failOn ? { failOn: failOn as Threshold } : {});
    }
  }
  try {
    const structuredContent = run(), text = JSON.stringify(structuredContent);
    check(Buffer.byteLength(text) <= maxFrame / 3, "Report too large");
    return { content: [{ type: "text", text }], structuredContent, isError: false };
  } catch (err) {
    return { content: [{ type: "text", text: err instanceof DenytraceError ? err.message : "Invalid configuration" }], isError: true };
  }
}
function error(id: unknown, code: number, message: string) { return { jsonrpc: "2.0", id, error: { code, message } }; }
function session() {
  let ready = false;
  return (frame: Buffer) => {
    let request: unknown;
    try {
      const raw = new TextDecoder("utf-8", { fatal: true }).decode(frame);
      if (!raw.trim()) return;
      request = JSON.parse(raw);
      if (object(request)) json(raw, "request", false, 72);
    } catch (e) {
      if (e instanceof DenytraceError) return error(null, -32600, "Invalid request");
      return error(null, -32700, "Parse error");
    }
    if (!object(request) || request.jsonrpc !== "2.0" || typeof request.method !== "string" ||
      "id" in request && typeof request.id !== "string" && !Number.isSafeInteger(request.id))
      return error(null, -32600, "Invalid request");
    const { id, method, params = {} } = request;
    if (id === undefined) return;
    if (!ready && method !== "initialize" || ready && method === "initialize") return error(id, -32600, "Invalid initialization state");
    const ok = (result: unknown) => ({ jsonrpc: "2.0", id, result });
    try {
      check(object(params) && (!("_meta" in params) || object(params._meta)));
      switch (method) {
        case "initialize":
          only(params, ["protocolVersion", "clientInfo", "capabilities", "_meta"]);
          check(!("protocolVersion" in params) || typeof params.protocolVersion === "string");
          for (const k of ["clientInfo", "capabilities"]) if (k in params) check(object(params[k]));
          ready = true;
          return ok({ protocolVersion: "2025-11-25", capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "denytrace", version: VERSION } });
        case "ping": only(params, ["_meta"]); return ok({});
        case "tools/list":
          only(params, ["_meta", "cursor"]);
          check(!("cursor" in params) || typeof params.cursor === "string");
          return ok({ tools });
        case "tools/call": return ok(call(params));
        default: return error(id, -32601, "Method not found");
      }
    } catch { return error(id, -32602, "Invalid params"); }
  };
}

export async function serve() {
  const buffer = Buffer.allocUnsafe(maxFrame), handle = session();
  let offset = 0, skipping = false;
  async function send(result: unknown) {
    if (result && !process.stdout.write(JSON.stringify(result) + "\n")) await once(process.stdout, "drain");
  }
  for await (const chunk of process.stdin as AsyncIterable<Buffer>) {
    let start = 0;
    while (start < chunk.length) {
      const newline = chunk.indexOf(10, start);
      const end = newline < 0 ? chunk.length : newline;
      if (!skipping && offset + end - start > maxFrame) {
        skipping = true;
        await send(error(null, -32600, "Frame exceeds 8 MiB"));
      }
      if (!skipping) offset += chunk.copy(buffer, offset, start, end);
      if (newline < 0) break;
      if (!skipping) await send(handle(buffer.subarray(0, offset)));
      skipping = false;
      offset = 0;
      start = newline + 1;
    }
  }
  if (offset && !skipping) await send(handle(buffer.subarray(0, offset)));
}
