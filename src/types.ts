export const VERSION = "0.1.1";
export const meta = {
  schemaVersion: 1, tool: "denytrace", version: VERSION, profileVersion: "2026-12-19",
  authorityNotice: "Static configuration explanation only; the target harness and OS sandbox are authoritative at runtime.",
} as const;
export const paths = [
  ".claude/settings.json", ".claude/settings.local.json", ".codex/config.toml",
  ".gemini/settings.json", ".mcp.json", ".cursor/mcp.json",
] as const;
export const rulesDir = ".codex/rules";
export const fileCap = 256 * 1024;
export const totalCap = 4 * fileCap;
export const harnesses = ["claude", "codex", "gemini"] as const;
export type Harness = typeof harnesses[number];
export type Dict = Record<string, unknown>;
export type ConfigMap = Record<string, string | Dict>;
export type Basis = "documented" | "conditional" | "unknown";
export type Decision = "allow" | "ask" | "deny" | "default" | "unknown";
export type Classification = "escalation" | "restriction" | "neutral" | "unknown";
export type Threshold = "high" | "medium" | "low";
export type Severity = Threshold | "info" | "error";
export type Location = { file: string; pointer: string; line: number };
export type Match = Location & { category: string; rule: string };
export type Finding = Location & { id: string; severity: Severity; rule: string; why: string; fix: string; basis: Basis };
export type Change = Location & { classification: Classification; field: string; reason: string; rule?: string };
export interface Query { harness: Harness; tool: string; input: string }
export interface AuditOptions { failOn?: Threshold }
export interface DiffOptions { strict?: boolean }
export class DenytraceError extends Error {
  override name = "DenytraceError";
  constructor(message: string, readonly finding?: Finding) { super(message); }
}
export function check(value: unknown, message = "Invalid input"): asserts value {
  if (!value) throw new DenytraceError(message);
}
export function object(value: unknown): value is Dict {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
export function pointer(parent: string, key: string | number) {
  return parent + "/" + String(key).replaceAll("~", "~0").replaceAll("/", "~1");
}
export function duplicate(file: string, line: number): never {
  throw new DenytraceError("DT012 duplicate key at " + file + ":" + line, {
    file, line, pointer: "", id: "DT012", rule: "duplicate key", severity: "error",
    basis: "documented", why: "Duplicate declarations are ambiguous.", fix: "Keep one declaration per key.",
  });
}
export function mask(value: unknown) {
  return "[redacted:" + (typeof value === "string" ? value : JSON.stringify(value)).length + "]";
}
export function safe(value: string) {
  return value.length > 512 || /[\p{Cc}\p{Cf}]|bearer\s|sk-|ghp_|:\/\/[^/\s]*@|--?\S*(?:token|key|secret|password|auth|bearer)|(?:token|password|secret|api_key)=/iu.test(value)
    ? mask(value) : value;
}
export function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(item => typeof item === "string" && item.length <= 4096);
}
export type Parsed = { data: Dict; lines: Map<string, number>; partial?: number };
