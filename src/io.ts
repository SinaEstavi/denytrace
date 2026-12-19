import { closeSync, constants, fstatSync, lstatSync, openSync, opendirSync, readSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, parse as parsePath, relative, resolve, sep } from "node:path";
import { LoadedConfigs, parse, type Source } from "./config.js";
import { check, DenytraceError, fileCap, paths, rulesDir, totalCap, type ConfigMap } from "./types.js";
import { json } from "./json.js";

export function decode(data: Buffer) {
  try { return new TextDecoder("utf-8", { fatal: true }).decode(data); }
  catch { throw new DenytraceError("Invalid UTF-8"); }
}
export function guarded<T>(fn: () => T): T {
  try { return fn(); }
  catch (e) {
    if (e instanceof DenytraceError) throw e;
    throw new DenytraceError("Cannot read requested configuration or root");
  }
}
function verified(path: string, optional = false) {
  const full = resolve(path);
  const root = parsePath(full).root;
  let cursor = root;
  for (const part of relative(root, full).split(sep).filter(Boolean)) {
    cursor = join(cursor, part);
    const st = lstatSync(cursor, { throwIfNoEntry: false });
    if (!st && optional) return undefined;
    // Darwin's standard system aliases may be ancestors of a temporary root.
    const system = process.platform === "darwin" && cursor !== full && ["/tmp", "/etc", "/var"].includes(cursor)
      && realpathSync(cursor) === "/private" + cursor;
    check(st && (!st.isSymbolicLink() || system), "Missing root or symbolic link rejected");
    if (cursor !== full) check(st.isDirectory() || system, "Expected directory");
  }
  return realpathSync(full);
}
export function directory(path: string) {
  const root = verified(path)!;
  check(lstatSync(root).isDirectory(), "Expected directory");
  return root;
}
function read(path: string, cap: number) {
  const st = lstatSync(path);
  check(st.isFile() && st.size <= cap, "Expected bounded regular file");
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const opened = fstatSync(fd);
    check(opened.isFile() && opened.dev === st.dev && opened.ino === st.ino && realpathSync(path) === path,
      "File changed during open");
    const buffer = Buffer.allocUnsafe(cap + 1);
    let size = 0;
    while (size <= cap) {
      const n = readSync(fd, buffer, size, cap + 1 - size, null);
      if (!n) break;
      size += n;
    }
    check(size <= cap && size === st.size, "Oversize or changing file");
    return decode(buffer.subarray(0, size));
  } finally { closeSync(fd); }
}

export function loadProjectConfigs(dir: string) {
  return cliConfigs(dir, false, false);
}

// Scope labels and physical paths are fixed here, never supplied by MCP.
export function cliConfigs(dir: string, user: boolean, managed: boolean) {
  return guarded(() => {
    const root = directory(dir);
    const all: ConfigMap = {};
    let remaining = totalCap;
    function include(scope: string, label: string, path: string) {
      const found = verified(path, true);
      if (!found) return;
      if (!scope) check(relative(root, found) === label.split("/").join(sep), "Path outside project");
      const text = read(found, Math.min(fileCap, remaining));
      remaining -= Buffer.byteLength(text);
      all[scope ? "@" + scope + "/" + label : label] = text;
    }
    if (user) for (const label of [paths[0], paths[2], paths[3], paths[5]]) include("user", label, join(homedir(), label));
    for (const name of paths) include("", name, join(root, name));
    const rules = verified(join(root, rulesDir), true);
    if (rules) {
      const handle = opendirSync(rules);
      try {
        for (let item; (item = handle.readSync());) {
          check(!item.isSymbolicLink(), "Symlink in rules directory");
          all[rulesDir + "/*"] = "";
        }
      } finally { handle.closeSync(); }
    }
    if (managed) {
      const mac = process.platform === "darwin", windows = process.platform === "win32";
      const claude = mac ? "/Library/Application Support/ClaudeCode" : windows ? "C:/Program Files/ClaudeCode" : "/etc/claude-code";
      const gemini = mac ? "/Library/Application Support/GeminiCli" : windows ? "C:/ProgramData/gemini-cli" : "/etc/gemini-cli";
      include("managed", paths[0], join(claude, "managed-settings.json"));
      include("managed", paths[3], join(gemini, "settings.json"));
      if (!windows) include("managed", paths[2], "/etc/codex/config.toml");
    }
    return new LoadedConfigs(all);
  });
}

export function snapshot(path: string): Source {
  return guarded(() => {
    const file = verified(path)!;
    if (lstatSync(file).isDirectory()) return loadProjectConfigs(file);
    check(file.endsWith(".json") && directory(dirname(file)), "Expected a JSON snapshot");
    const configs = json(read(file, totalCap), "snapshot", false, 65).data as ConfigMap;
    parse(configs);
    return configs;
  });
}
