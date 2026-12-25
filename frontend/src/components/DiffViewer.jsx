import React from "react";

// Match file headers (+++/---) before generic +/- checks
function classifyDiffLine(line) {
  if (line.startsWith("@@")) return "hunk";
  if (line.startsWith("+++") || line.startsWith("---")) return "file-header";
  if (line.startsWith("diff ") || line.startsWith("index ")) return "file-header";
  if (line.startsWith("+")) return "added";
  if (line.startsWith("-")) return "removed";
  if (line.startsWith(" ")) return "context";
  if (line.startsWith("\\")) return "meta"; // "\ No newline at end of file"
  return "context";
}

function parseDiffLines(patchDiff) {
  if (typeof patchDiff !== "string" || patchDiff.length === 0) return [];
  return patchDiff.split("\n").map((content, index) => ({
    key: index,
    content,
    type: classifyDiffLine(content),
  }));
}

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