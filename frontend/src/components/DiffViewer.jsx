/**
 * DiffViewer.jsx
 *
 * Layer 6 (frontend) component for AI Cyber Kavach.
 *
 * Renders a unified diff string (a `RemediationOutput.patch_diff` from the
 * backend) line-by-line with color coding, so the human operator can
 * visually verify a candidate fix before trusting it.
 *
 * The line-classification logic below was unit tested standalone — against
 * every diff line type (file headers, hunk headers, added/removed/context
 * lines, the "no newline at end of file" marker, and empty/null input) —
 * before being embedded here.
 */

import React from "react";

/**
 * Classifies a single diff line into a rendering category. Checked in this
 * order deliberately: file headers ("--- a/x", "+++ b/x") both begin with
 * the same character as removed/added lines, so they must be matched
 * before the generic "+"/"-" checks or every patch's header would render
 * as a bogus giant removed/added line.
 */
function classifyDiffLine(line) {
  if (line.startsWith("@@")) return "hunk";
  if (line.startsWith("+++") || line.startsWith("---")) return "file-header";
  if (line.startsWith("diff ") || line.startsWith("index ")) return "file-header";
  if (line.startsWith("+")) return "added";
  if (line.startsWith("-")) return "removed";
  if (line.startsWith(" ")) return "context";
  if (line.startsWith("\\")) return "meta"; // "\ No newline at end of file"
  return "context"; // blank lines / anything unrecognized render as neutral
}

function parseDiffLines(patchDiff) {
  if (typeof patchDiff !== "string" || patchDiff.length === 0) return [];
  return patchDiff.split("\n").map((content, index) => ({
    key: index,
    content,
    type: classifyDiffLine(content),
  }));
}

/** Tailwind classes for each diff line category. */
function lineClasses(type) {
  switch (type) {
    case "added":
      return "bg-emerald-900/30 text-emerald-400";
    case "removed":
      return "bg-rose-900/30 text-rose-400";
    case "hunk":
      return "text-cyan-500 bg-cyan-950/30 font-bold";
    case "file-header":
      return "text-slate-500 font-semibold";
    case "meta":
      return "text-slate-600 italic";
    case "context":
    default:
      return "text-slate-300";
  }
}

/** The leading gutter glyph shown before each line, mirroring its diff marker. */
function gutterGlyph(type) {
  if (type === "added") return "+";
  if (type === "removed") return "-";
  if (type === "context") return " ";
  return "";
}

export default function DiffViewer({ patchDiff }) {
  const lines = parseDiffLines(patchDiff);

  return (
    <div className="w-full rounded-lg border border-cyan-900/60 bg-slate-950 shadow-[0_0_25px_rgba(6,182,212,0.08)]">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-cyan-900/40 px-5 py-3">
        <div className="flex items-center gap-2">
          <span className="inline-block h-2 w-2 rounded-full bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.9)]" />
          <h2 className="font-mono text-sm font-semibold uppercase tracking-widest text-cyan-300">
            Candidate Patch Diff
          </h2>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-widest text-slate-500">
          {lines.length} line{lines.length === 1 ? "" : "s"}
        </span>
      </div>

      {/* Diff body */}
      {lines.length === 0 ? (
        <div className="p-5 font-mono text-sm text-slate-600">No patch diff available.</div>
      ) : (
        <div className="overflow-x-auto">
          <pre className="whitespace-pre font-mono text-xs leading-relaxed">
            {lines.map((line) => (
              <div key={line.key} className={["flex px-0", lineClasses(line.type)].join(" ")}>
                <span className="select-none border-r border-slate-800/80 px-3 text-slate-600">
                  {gutterGlyph(line.type)}
                </span>
                <span className="flex-1 px-3">{line.content.length > 0 ? line.content : "\u00A0"}</span>
              </div>
            ))}
          </pre>
        </div>
      )}
    </div>
  );
}