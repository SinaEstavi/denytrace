import { execFileSync } from "node:child_process";
import { lstatSync } from "node:fs";
import { dirname, join } from "node:path";
import { diffPolicies } from "./diff.js";
import { decode, directory, guarded } from "./io.js";
import { check, DenytraceError, fileCap, paths, rulesDir, totalCap, type ConfigMap, type DiffOptions } from "./types.js";

const globals = [
  "--no-pager", "--no-replace-objects", "--no-lazy-fetch", "--no-optional-locks", "--literal-pathspecs",
  "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + (process.platform === "win32" ? "NUL" : "/dev/null"),
  "-c", "diff.external=", "-c", "core.quotePath=false", "-c", "color.ui=false", "-c", "core.untrackedCache=false",
  "-c", "submodule.recurse=false", "-c", "protocol.allow=never", "-c", "log.showSignature=false",
];
function runner(cwd: string) {
  return (...args: string[]) => {
    try {
      return decode(execFileSync("git", [...globals, ...args], {
        cwd, shell: false, timeout: 15000, maxBuffer: args[0] === "show" ? fileCap : totalCap,
        stdio: ["ignore", "pipe", "pipe"],
        env: { PATH: process.env.PATH, LANG: "C", LC_ALL: "C", GIT_TERMINAL_PROMPT: "0",
          GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null" },
      }));
    } catch { throw new DenytraceError("Git read failed. Check refs, available history and Git >= 2.44."); }
  };
}
type Git = ReturnType<typeof runner>;
function commitId(git: Git, ref: string) {
  check(/^[\w][\w./~^-]*$/.test(ref) && !ref.includes(".."), "Invalid Git ref");
  const id = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").trim();
  check(/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(id), "Invalid Git OID");
  return id;
}
function tree(git: Git, id: string): ConfigMap {
  const configs: ConfigMap = {};
  const directories = [".claude", ".codex", ".gemini", ".cursor"];
  const list = (...names: string[]) => git("ls-tree", "-z", id, "--", ...names).split("\0").filter(Boolean);
  for (const row of list(...directories)) check(row.startsWith("040000 tree "), "Invalid Git config directory");
  for (const row of list(...paths, rulesDir)) {
    const name = row.slice(row.indexOf("\t") + 1);
    if (name === rulesDir) {
      check(row.startsWith("040000 tree "), "Invalid Git rules directory");
      configs[rulesDir + "/*"] = "";
      continue;
    }
    check(paths.some(p => p === name) && /^100(?:644|755) blob /.test(row) && !Object.hasOwn(configs, name),
      "Unexpected Git path or file type");
    configs[name] = git("show", "--no-ext-diff", "--no-textconv", "--no-color", id + ":" + name, "--");
  }
  return configs;
}
export function diffGitConfigs(dir: string, range: string, options: DiffOptions = {}) {
  return guarded(() => {
    const refs = range.split("..");
    check(refs.length === 2, "Expected base..head");
    const cwd = directory(dir), probe = runner(cwd);
    const v = /^git version (\d+)\.(\d+)/.exec(probe("--version"));
    check(v && (+v[1]! > 2 || (+v[1]! === 2 && +v[2]! >= 44)), "Git >= 2.44 required");
    const top = directory(probe("rev-parse", "--show-toplevel").replace(/\r?\n$/, ""));
    for (let path = cwd; ; path = dirname(path)) {
      const marker = lstatSync(join(path, ".git"), { throwIfNoEntry: false });
      if (marker) {
        check(path === top && (marker.isFile() || marker.isDirectory()), "Unexpected Git root");
        break;
      }
      check(path !== dirname(path), "Git root not found");
    }
    const git = runner(top);
    const base = commitId(git, refs[0]!), head = commitId(git, refs[1]!);
    return diffPolicies(tree(git, base), tree(git, head), options);
  });
}
