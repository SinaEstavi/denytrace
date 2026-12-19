import { RULES, type AuditReport } from "./audit.js";
import type { Explanation } from "./explain.js";
import type { DiffReport } from "./diff.js";
import { VERSION, type Finding } from "./types.js";

export function formatSarif(report: Pick<AuditReport, "findings">) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "denytrace", version: VERSION, rules: Object.entries(RULES).map(([id, [, why, fix]]) =>
        ({ id, shortDescription: { text: why }, help: { text: fix } })) } },
      results: report.findings.map((f: Finding) => ({
        ruleId: f.id, level: ["error", "high"].includes(f.severity) ? "error" : f.severity === "info" ? "note" : "warning",
        message: { text: [f.rule, f.why, f.fix].join(" ") },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line } } }],
        properties: { pointer: f.pointer, basis: f.basis, severity: f.severity },
      })),
    }],
  };
}

export function formatText(report: AuditReport | DiffReport | Explanation) {
  const lines: string[] = [];
  if ("decision" in report) {
    lines.push(report.harness + " " + report.decision + " (" + report.basis + ") · profile " + report.profileVersion);
    for (const r of report.matchedRules) lines.push(r.file + ":" + r.line + " " + r.pointer + " " + r.category + " " + r.rule);
    if (Object.keys(report.axes).length) lines.push("Declarations " + JSON.stringify(report.axes));
    for (const note of report.assumptions) lines.push("Assumption · " + note);
    for (const note of report.unresolved) lines.push("Unresolved · " + note);
  } else if ("findings" in report) {
    lines.push("Audit · " + report.findings.length + " findings");
    for (const f of report.findings)
      lines.push(f.id + " " + f.severity + " " + f.file + ":" + f.line + " " + f.rule + " · " + f.why + " " + f.fix);
    for (const entry of [...report.servers, ...report.settings]) lines.push(JSON.stringify(entry));
  } else {
    lines.push("Diff · " + report.classifications.join(", "));
    for (const c of report.changes)
      lines.push(c.classification + " " + c.file + ":" + c.line + " " + c.pointer + " " + (c.rule ?? "") + " · " + c.reason);
  }
  lines.push(report.authorityNotice);
  return lines.join("\n");
}
