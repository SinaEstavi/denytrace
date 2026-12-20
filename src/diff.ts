import { isDeepStrictEqual } from "node:util";
import { coverage, loc, orders, parse, type Doc, type Field, type Source } from "./config.js";
import { check, meta, object, pointer, safe, strings, type Change, type Classification, type DiffOptions } from "./types.js";

function direction(wider: boolean): Classification { return wider ? "escalation" : "restriction"; }
const tool = (rule: string) => rule.split("(", 1)[0]!;
const group = (rule: string) => tool(rule).replace(/^(mcp__[^_]+)__.*/, "$1");
const parentSegment = /(?:^|[/\\(])\.\.(?:[/\\)]|$)/;
const parentAlternative = /[{,]\.\.[,}]/;
const dotSegment = /(?:^|[/(])\.\.?(?:[/)]|$)/;
const body = (r: string) => r.replace(/^[^(]*\((?:\.\/)?/, "");
// Only compare containment we can prove for the supported patterns.
function covers(a: string, b: string, roots: boolean) {
  if (!roots) {
    if (/[\\{}]/.test(a + b)) return false;
    if (dotSegment.test(body(a)) || dotSegment.test(body(b))) return false;
  }
  if (a === b || a === "*") return true;
  if (roots) return !/(?:^|\/)\.\.?(?:\/|$)|[*?[\]~\\]/.test(a + "/" + b) &&
    b.startsWith(a.replace(/\/$/, "") + "/");
  if (a.endsWith("__*")) return b.startsWith(a.slice(0, -1));
  if (!a.includes("(")) return b.startsWith(a + "(") || (a.startsWith("mcp__") && b.startsWith(a + "__"));
  if (a.endsWith("(*)")) return b === a.slice(0, -3) || b.startsWith(a.slice(0, -2));
  if (!b.endsWith(")")) return false;
  if (a.endsWith(":*)") || a.endsWith(" *)")) {
    const prefix = a.slice(0, -3);
    return b === prefix + ")" || b.startsWith(prefix + " ");
  }
  return a.endsWith("/**)") && b.startsWith(a.slice(0, -3));
}

function compareList(old: string[], next: string[], f: Field, emit: (c: Classification, why: string, rule?: string) => void) {
  const inverse = ["ask", "deny", "disabled"].includes(f.kind);
  const a = new Set(old), b = new Set(next);
  let gone = [...a].filter(r => !b.has(r)), added = [...b].filter(r => !a.has(r));
  const roots = f.kind === "roots";
  if (gone.length * added.length > 65536) {
    emit("unknown", "Comparison budget exceeded");
    for (const r of inverse ? gone : added) emit("escalation", "Review changed scope", r);
    return;
  }
  // Classify risky endpoints once, before glob comparisons can obscure them.
  if (["allow", "deny", "ask"].includes(f.kind)) {
    const remaining: string[] = [];
    for (const rule of inverse ? gone : added) {
      if (parentSegment.test(rule) || (rule.includes("{") && parentAlternative.test(rule))) {
        emit("escalation", "Parent segment in added grant or removed constraint", rule);
        // A single same-tool replacement is one risky change, with no proven narrowing.
        if (gone.length === 1 && added.length === 1 && tool(gone[0]!) === tool(added[0]!)) return;
      } else remaining.push(rule);
    }
    if (inverse) gone = remaining;
    else added = remaining;
  }
  // Compare each endpoint against the opposite set, never sum signed scores.
  for (const [items, other, more] of [[gone, added, false], [added, gone, true]] as const) {
    for (const rule of items) {
      if (other.some(r => covers(r, rule, roots))) continue;
      const wider = other.some(r => covers(rule, r, roots));
      if (!wider && other.some(r => (roots || group(r) === group(rule)) && /[*?[\]]/.test(rule + r))) {
        emit("unknown", "Incomparable patterns", rule);
      } else emit(direction(more !== inverse), more ? "Added or widened scope" : "Removed or narrowed scope", rule);
    }
  }
}

function compareFile(prev: Doc | undefined, next: Doc | undefined, changes: Change[]) {
  const old = new Map(prev?.fields.map(f => [f.path, f]));
  const current = new Map(next?.fields.map(f => [f.path, f]));
  if (prev?.partial || next?.partial) {
    const doc = next?.partial ? next : prev!;
    changes.push({ ...loc(doc, ""), line: doc.partial!, field: "unmodeled", classification: "unknown",
      reason: "Incomplete source coverage" });
  }
  for (const key of new Set([...old.keys(), ...current.keys()])) {
    const left = old.get(key), right = current.get(key), f = (right ?? left)!;
    const a = left?.value, b = right?.value;
    if (isDeepStrictEqual(a, b)) continue;
    const emit = (classification: Classification, reason: string, rule?: string) => {
      changes.push({ file: f.file, line: f.line, pointer: f.pointer, field: f.field, classification, reason,
        ...(rule === undefined ? {} : { rule: safe(rule) }) });
    };
    if (f.server !== undefined && f.kind !== "server" &&
        (!prev?.servers.has(f.server) || !next?.servers.has(f.server))) continue;
    if (left?.kind === "unknown" || right?.kind === "unknown") {
      emit("unknown", "Unmodeled declaration changed");
    } else if (f.kind === "server") {
      emit(direction(!!right), right ? "New MCP server" : "Removed MCP server", f.server);
    } else if (f.kind === "execution") {
      emit(direction(!!right), right ? "Configured execution or endpoint added or changed" : "Execution declaration removed");
    } else if (f.kind === "env" || f.kind === "headers") {
      const before = object(a) ? a : {}, after = object(b) ? b : {};
      for (const k of new Set([...Object.keys(before), ...Object.keys(after)])) {
        if (Object.hasOwn(before, k) && Object.hasOwn(after, k) && isDeepStrictEqual(before[k], after[k])) continue;
        const exists = Object.hasOwn(after, k);
        const doc = exists ? next! : prev!;
        changes.push({ ...loc(doc, pointer(key, k)), field: f.field, classification: direction(exists),
          rule: safe(k), reason: exists ? "Key added or value changed (redacted)" : "Key removed" });
      }
    } else if (f.kind === "mode") {
      const order = orders[f.field as keyof typeof orders];
      const index = (v: unknown) => order.findIndex(s => s === v);
      const from = index(a), to = index(b);
      if (from >= 0 && to >= 0) emit(direction(to > from), String(a) + " → " + String(b));
      else if (to === order.length - 1 || from === 0) emit("escalation", "Most permissive mode added or strongest constraint removed");
      else if (to === 0 || from === order.length - 1) emit("restriction", "Strongest constraint added or most permissive mode removed");
      else emit("unknown", "Inherited mode unspecified");
    } else if (f.kind === "flag" || f.kind === "negative" || f.kind === "sandbox") {
      const positive = f.kind === "flag";
      emit(direction((right ? b === true : a === false) === positive), "Boolean declaration changed");
    } else if ((f.kind === "tools" || f.kind === "core") && (!left || !right)) {
      emit(direction(!right), right ? "Tool filter introduced" : "Tool filter removed");
    } else {
      check((!left || strings(a)) && (!right || strings(b)));
      compareList(a as string[] ?? [], b as string[] ?? [], f, emit);
    }
  }
}

export function diffPolicies(before: Source, after: Source, options: DiffOptions = {}) {
  check(options.strict === undefined || typeof options.strict === "boolean");
  const left = parse(before), right = parse(after);
  const old = new Map(left.map(d => [d.file, d])), next = new Map(right.map(d => [d.file, d]));
  const changes: Change[] = [];
  for (const file of [...new Set([...old.keys(), ...next.keys()])].sort()) compareFile(old.get(file), next.get(file), changes);
  const classifications: Classification[] = [...new Set(changes.map(c => c.classification))];
  if (!classifications.length) classifications.push("neutral");
  const incomplete = classifications.includes("unknown");
  const escalation = classifications.includes("escalation");
  return { ...meta, changes, classifications, escalation, incomplete, strictFailure: !!options.strict && incomplete,
    before: coverage(left), after: coverage(right) };
}
export type DiffReport = ReturnType<typeof diffPolicies>;
