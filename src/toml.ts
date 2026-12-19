import { check, DenytraceError, duplicate, object, pointer, type Dict, type Parsed } from "./types.js";
import { json } from "./json.js";

// Project the supported single-line strings, integers, booleans, arrays
// and inline tables to JSON. Stop at the first unsupported construct so
// text inside it cannot become a new assignment.
const token = /"""|'''|"(?:[^"\\\r\n]|\\[^\r\n])*"|'[^'\r\n]*'|#[^\r\n]*|[ \t]+|\r?\n|[+\w-]+|[\s\S]/gy;
function name(t: string): string {
  if (t.startsWith("'")) return t.slice(1, -1);
  if (t.startsWith('"')) return JSON.parse(t);
  check(/^[\w-]+$/.test(t), "Invalid TOML key");
  return t;
}
export function toml(raw: string, file: string): Parsed {
  const data: Dict = Object.create(null);
  const lines = new Map<string, number>();
  const tables = new Set<string>(), sealed = new Set<string>();
  let table: string[] = [], line = 1, start = 1, depth = 0, budget = 8 * 1024 * 1024;
  let row: string[] = [];
  const partial = () => ({ data, lines, partial: start });
  function mark(path: string, at: number) {
    check((budget -= path.length) >= 0 && lines.size < 100000, "Source map limit exceeded");
    lines.set(path, at);
  }
  function project(): boolean {
    if (!row.length) return true;
    const header = row[0] === "[";
    if (header && row[1] === "[") return false;
    const end = header ? row.length - 1 : row.indexOf("=");
    check(end > 0 && (!header || row[end] === "]"), "Invalid TOML declaration");
    const keys = header ? [] : [...table];
    for (let i = header ? 1 : 0; i < end; i += 2) {
      keys.push(name(row[i]!));
      check(i + 1 === end || (row[i + 1] === "." && i + 2 < end), "Invalid dotted key");
    }
    check(keys.length > 0 && keys.length < 64, "Invalid table depth");
    let target = data, path = "";
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i]!;
      path = pointer(path, key);
      if (sealed.has(path)) duplicate(file, start);
      if (!header && i === keys.length - 1) break;
      if (!Object.hasOwn(target, key)) {
        target[key] = Object.create(null);
        mark(path, start);
      }
      const child = target[key];
      check(object(child), "Invalid TOML table");
      target = child;
      if (!header && i >= table.length) tables.add(path);
    }
    if (header) {
      if (tables.has(path)) duplicate(file, start);
      tables.add(path);
      mark(path, start);
      table = keys;
      return true;
    }
    const key = keys.at(-1)!;
    if (Object.hasOwn(target, key)) duplicate(file, start);
    const parts: string[] = [];
    for (let i = end + 1; i < row.length; i++) {
      const t = row[i]!;
      if (row[i + 1] === "=") parts.push(JSON.stringify(name(t)));
      else if (t === "=") parts.push(":");
      else if (t === ",") {
        let n = i + 1;
        while (row[n] === "\n") n++;
        if (row[n] === "]") {
          let j = i - 1;
          while (row[j] === "\n") j--;
          check(row[j] !== "[" && row[j] !== ",", "Invalid array");
        } else parts.push(t);
      }
      else if ("[]{},\n".includes(t) || t === "true" || t === "false") parts.push(t);
      else if (t.startsWith('"') || t.startsWith("'")) parts.push(JSON.stringify(name(t)));
      else if (/^[+-]?(?:0|[1-9](?:_?\d)*)$/.test(t)) {
        const number = Number(t.replaceAll("_", ""));
        if (!Number.isSafeInteger(number)) return false;
        parts.push(String(number));
      } else {
        // Date/time, float, non-decimal integer and dotted inline keys
        // require a richer profile. Bare strings are invalid TOML.
        if (/^[+-]?(?:\d|inf$|nan$)/.test(t) || t === "." || t === ":" || row[i + 1] === ".") return false;
        throw new DenytraceError("Invalid TOML literal");
      }
    }
    const value = json('{"v":' + parts.join(" ") + "}", "TOML value", false, 64 - keys.length);
    check(Object.keys(value.data).length === 1, "Invalid value");
    target[key] = value.data.v;
    sealed.add(path);
    for (const [p, n] of value.lines) mark(path + p.slice(2), start + n - 1);
    return true;
  }
  try {
    for (const [t] of raw.matchAll(token)) {
      if (t.startsWith("#") || /^[ \t]/.test(t)) continue;
      if (t.endsWith("\n")) {
        if (!depth) {
          if (!project()) return partial();
          row = [];
        } else row.push("\n");
        line++;
        continue;
      }
      if (!row.length) start = line;
      if (t === '"""' || t === "'''" || (t.startsWith('"') && /\\(?:U[0-9a-fA-F]{8}|e|x[0-9a-fA-F]{2})/.test(t))) return partial();
      check(t !== "'" && t !== '"', "Unterminated TOML string");
      if (t === "{" || t === "[") depth++;
      if (t === "}" || t === "]") depth--;
      check(depth >= 0 && depth <= 64, "Invalid TOML depth");
      row.push(t);
    }
    check(!depth, "Unclosed TOML container");
    return project() ? { data, lines } : partial();
  } catch (e) {
    if (e instanceof DenytraceError && e.finding) {
      if (e.finding.file === file) throw e;
      duplicate(file, start + e.finding.line - 1);
    }
    throw new DenytraceError("Invalid TOML at " + file + ":" + start);
  }
}
