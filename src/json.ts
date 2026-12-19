import { check, DenytraceError, duplicate, object, pointer, type Parsed } from "./types.js";

// Preserve offsets and line breaks through JSONC normalization. JSON.parse
// owns syntax and decoding, including all escaped names and string values.
function jsonc(text: string) {
  const masked = text.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\r\n]*|\/\*[\s\S]*?\*\/|["/]/g, token => {
    check(token.length > 1, "Malformed JSONC string or comment");
    return token.startsWith("/") ? token.replace(/[^\r\n]/g, " ") : token;
  });
  return masked.replace(/"(?:[^"\\]|\\.)*"|,([ \t\r\n]*)(?=[}\]])/g, (token, spaces, offset) => {
    if (token[0] !== ",") return token;
    let i = offset - 1;
    while (i >= 0 && /[ \t\r\n]/.test(masked[i]!)) i--;
    check(i >= 0 && !"[{,".includes(masked[i]!), "Invalid trailing comma");
    return " " + spaces;
  });
}

export function json(text: string, file: string, comments = true, maxDepth = 64): Parsed {
  const raw = comments ? jsonc(text) : text;
  let data: unknown;
  try { data = JSON.parse(raw); }
  catch { throw new DenytraceError("Invalid JSON in " + file); }
  check(object(data), "Expected object in " + file);
  const lines = new Map<string, number>();
  const stack: { path: string; array: boolean; index: number; name: string; key: boolean }[] = [];
  let line = 1, budget = 8 * 1024 * 1024;
  for (const [t] of raw.matchAll(/"(?:[^"\\]|\\.)*"|\r\n?|\n|[{}[\],]|[^ \t\n\r"{}[\],:]+/g)) {
    if (t[0] === "\r" || t === "\n") { line++; continue; }
    const parent = stack.at(-1);
    if (t === "}" || t === "]") { stack.pop(); continue; }
    if (t === ",") { parent!.key = !parent!.array; continue; }
    if (parent?.key) {
      parent.name = JSON.parse(t) as string;
      parent.key = false;
      const key = pointer(parent.path, parent.name);
      if (lines.has(key)) duplicate(file, line);
      check((budget -= key.length) >= 0 && lines.size < 100000, "Source map limit exceeded");
      lines.set(key, line);
      continue;
    }
    const path = parent ? pointer(parent.path, parent.array ? parent.index++ : parent.name) : "";
    if (parent?.array) {
      check((budget -= path.length) >= 0 && lines.size < 100000, "Source map limit exceeded");
      lines.set(path, line);
    }
    if (t === "[" || t === "{") {
      check(stack.length < maxDepth, "Configuration depth exceeds limit");
      stack.push({ path, array: t === "[", index: 0, name: "", key: t === "{" });
    }
  }
  return { data, lines };
}
