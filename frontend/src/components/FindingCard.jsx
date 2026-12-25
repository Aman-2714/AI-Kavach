import React from "react";

function getSeverityStyles(severity) {
  const normalized = typeof severity === "string" ? severity.toUpperCase() : "";
  switch (normalized) {
    case "CRITICAL":
    case "HIGH":
      return {
        border: "border-rose-500",
        badge: "bg-rose-500/15 text-rose-400 border-rose-500/50",
        dot: "bg-rose-400",
      };
    case "MEDIUM":
      return {
        border: "border-amber-500",
        badge: "bg-amber-500/15 text-amber-400 border-amber-500/50",
        dot: "bg-amber-400",
      };
    case "LOW":
    case "INFO":
      return {
        border: "border-cyan-500",
        badge: "bg-cyan-500/15 text-cyan-400 border-cyan-500/50",
        dot: "bg-cyan-400",
      };
    default:
      return {
        border: "border-slate-700",
        badge: "bg-slate-800 text-slate-400 border-slate-700",
        dot: "bg-slate-500",
      };
  }
}

function getVerdictStyles(verdict) {
  switch (verdict) {
    case "PASS":
      return "bg-emerald-500/15 text-emerald-400 border-emerald-500/50";
    case "FAIL":
      return "bg-rose-500/15 text-rose-400 border-rose-500/50";
    case "ERROR":
      return "bg-amber-500/15 text-amber-400 border-amber-500/50";
    default:
      return "bg-slate-800 text-slate-400 border-slate-700";
  }
}

function formatLines(start, end, legacyLine) {
  if (start !== undefined && start !== null) {
    return end && end !== start ? `Lines ${start}-${end}` : `Line ${start}`;
  }
  if (legacyLine !== undefined && legacyLine !== null) {
    return `Line ${legacyLine}`;
  }
  return null;
}

export default function FindingCard({ finding, record }) {
  const title = finding?.title || finding?.vulnerability_type || "Unclassified Vulnerability";
  const severity = finding?.severity || "UNKNOWN";
  const findingId = finding?.finding_id;
  const lineLabel = formatLines(finding?.line_start, finding?.line_end, finding?.line_number);
  const description = finding?.description;

  const reasoning = record?.reasoning;
  const rootCause = reasoning?.root_cause || reasoning?.analysis;
  const attackScenario = reasoning?.attack_scenario;

  const verification = record?.verification;
  const verdict = verification?.verdict || "NOT_RUN";

  const styles = getSeverityStyles(severity);

  return (
    <div
      className={[
        "w-full rounded-lg border-l-4 bg-slate-900 p-5 shadow-[0_0_20px_rgba(6,182,212,0.06)]",
        "border border-cyan-900/40",
        styles.border,
      ].join(" ")}
    >
      {/* Header row */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h3 className="truncate font-mono text-sm font-semibold uppercase tracking-widest text-slate-100">
            {title}
          </h3>
          <div className="mt-1 flex items-center gap-3 font-mono text-[11px] text-slate-500">
            {findingId && <span>ID: {findingId}</span>}
            {lineLabel && <span>{lineLabel}</span>}
            {finding?.source && <span>Source: {finding.source}</span>}
          </div>
        </div>

        <span
          className={[
            "inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1",
            "font-mono text-[10px] font-bold uppercase tracking-widest",
            styles.badge,
          ].join(" ")}
        >
          <span className={["h-1.5 w-1.5 rounded-full", styles.dot].join(" ")} />
          {severity}
        </span>
      </div>

      {/* Description */}
      <p className="mt-3 font-mono text-xs leading-relaxed text-slate-300">
        {description || "No description provided for this finding."}
      </p>

      {/* Reasoning */}
      {rootCause && (
        <div className="mt-4 space-y-3 rounded-md border-l-2 border-emerald-500/60 bg-slate-950 p-4">
          <div>
            <div className="mb-1 flex items-center gap-2">
              <span className="inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.9)]" />
              <span className="font-mono text-[10px] font-bold uppercase tracking-widest text-emerald-400">
                Root Cause Diagnostic
              </span>
            </div>
            <p className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-300">
              {rootCause}
            </p>
          </div>

          {attackScenario && (
            <div className="border-t border-slate-800/80 pt-2">
              <span className="font-mono text-[10px] font-bold uppercase tracking-widest text-cyan-400">
                Threat Scenario
              </span>
              <p className="mt-1 whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-400">
                {attackScenario}
              </p>
            </div>
          )}
        </div>
      )}

      {/* Sandbox Verification */}
      {verification && (
        <div className="mt-4 rounded-md border border-slate-800 bg-slate-950 p-4 font-mono">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[10px] font-bold uppercase tracking-widest text-cyan-400">
              Sandbox Verification
            </span>
            <span
              className={[
                "rounded-full border px-2.5 py-1 text-[10px] font-bold uppercase tracking-widest",
                getVerdictStyles(verdict),
              ].join(" ")}
            >
              {verdict}
            </span>
          </div>

          <div className="mt-2 flex items-center gap-4 text-[11px]">
            <span className="text-emerald-400">{verification.tests_passed ?? 0} passed</span>
            <span className="text-rose-400">{verification.tests_failed ?? 0} failed</span>
          </div>

          {verification.log_excerpt && (
            <pre className="mt-3 max-h-56 overflow-y-auto whitespace-pre-wrap break-words rounded border border-slate-800 bg-black/40 p-3 text-[11px] leading-relaxed text-slate-400">
              {verification.log_excerpt}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}