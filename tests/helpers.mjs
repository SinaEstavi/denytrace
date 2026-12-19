import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

export const claude = ".claude/settings.json";
export const codex = ".codex/config.toml";
export const gemini = ".gemini/settings.json";
export const mcp = ".mcp.json";
export const settings = permissions => ({ [claude]: { permissions } });
export const fixture = name => JSON.parse(readFileSync(new URL("../fixtures/" + name + ".json", import.meta.url)));
export const query = { harness: "claude", tool: "Bash", input: "git status" };
export function temp(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "denytrace-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}
export function save(root, configs) {
  for (const [path, value] of Object.entries(configs)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof value === "string" ? value : JSON.stringify(value));
  }
}
export const cli = (...args) => invoke(args);
export const bin = resolve("dist/cli.js");
export function invoke(args, options = {}) {
  return spawnSync(process.execPath, [bin, ...args], { encoding: "utf8", timeout: 15000, ...options });
}
