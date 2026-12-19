import type { Style } from "../core/style.ts";
import type { DoctorSeverity } from "../shared/doctor-types.ts";
import type { DoctorReport } from "./doctor.ts";

import { createStyle } from "../core/style.ts";
import { formatSupabaseSqlTools } from "../shared/app-peer.ts";

export function formatDoctor(report: DoctorReport, color: boolean): string {
  const style = createStyle(color);
  const lines = [style.paint("bold", "permdock doctor"), ""];
  for (const change of report.fixed) {
    lines.push(`  ${style.okMark} fixed ${change}`);
  }
  if (report.fixed.length > 0) {
    lines.push("");
  }
  for (const finding of report.findings) {
    const mark = markOf(finding.severity, style);
    lines.push(
      `  ${mark} ${style.paint("bold", finding.code)}  ${finding.message}`,
    );
    lines.push(
      `           ${style.paint("dim", `fix: ${finding.fix} [${finding.id}]`)}`,
    );
  }
  for (const item of report.ignored) {
    lines.push(`  ${style.paint("dim", `ignored ${item.id}: ${item.reason}`)}`);
  }
  if (report.findings.length === 0) {
    lines.push("  no findings");
  }
  if (report.tools !== undefined) {
    lines.push(
      "",
      `  ${style.paint("dim", `sql tools: ${formatSupabaseSqlTools(report.tools)}`)}`,
    );
  }
  lines.push("");
  const notes = report.findings.filter(
    (finding) => finding.severity === "info",
  ).length;
  lines.push(
    `  ${String(report.errors)} error${report.errors === 1 ? "" : "s"}, ${String(report.warnings)} warning${report.warnings === 1 ? "" : "s"}${notes === 0 ? "" : `, ${String(notes)} note${notes === 1 ? "" : "s"}`}`,
  );
  return `${lines.join("\n")}\n`;
}

function markOf(severity: DoctorSeverity, style: Style): string {
  switch (severity) {
    case "error":
      return style.errorMark;
    case "warning":
      return style.warnMark;
    case "info":
      return style.infoMark;
    default: {
      const unknown: never = severity;
      return unknown;
    }
  }
}
