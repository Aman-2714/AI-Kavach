import React, { useEffect, useState } from "react";

const STEPS = [
  { key: "DETECT", label: "Detect", statuses: ["PENDING"] },
  { key: "REASON", label: "Reason", statuses: ["REASONING_IN_PROGRESS"] },
  { key: "PATCH", label: "Patch", statuses: ["PATCH_GENERATED", "PATCH_INVALID"] },
  { key: "VERIFY", label: "Verify", statuses: ["VERIFYING"] },
  { key: "RESULT", label: "Result", statuses: ["VERIFIED", "VERIFICATION_FAILED", "ESCALATED"] },
];

const STATUS_TO_STEP_INDEX = {};
STEPS.forEach((step, index) => {
  step.statuses.forEach((s) => {
    STATUS_TO_STEP_INDEX[s] = index;
  });
});

function getActiveStepIndex(status) {
  return STATUS_TO_STEP_INDEX[status] ?? -1;
}

function isTerminalFailure(status) {
  return status === "VERIFICATION_FAILED" || status === "ESCALATED";
}

function isTerminalSuccess(status) {
  return status === "VERIFIED";
}

function isEscalated(status) {
  return status === "ESCALATED";
}

function getStepState(stepIndex, status) {
  const activeIndex = getActiveStepIndex(status);
  if (activeIndex === -1) return "pending";

  const isFinalStep = stepIndex === STEPS.length - 1;

  if (STEPS[stepIndex].key === "VERIFY" && isTerminalFailure(status)) return "failed";
  if (stepIndex < activeIndex) return "complete";
  if (stepIndex > activeIndex) return "pending";

  if (isFinalStep) {
    if (isTerminalFailure(status)) return "failed";
    if (isTerminalSuccess(status)) return "complete";
  }
  return "active";
}

function formatRetryBadge(retryCount) {
  if (!retryCount || retryCount <= 0) return null;
  return `Reflection / Self-Healing Triggered: Attempt ${retryCount}`;
}

function CheckIcon({ className }) {
  return (
    <svg viewBox="0 0 20 20" fill="currentColor" className={className} aria-hidden="true">
      <path fillRule="evenodd" d="M16.704 5.29a1 1 0 010 1.415l-7.5 7.5a1 1 0 01-1.414 0l-3.5-3.5a1 1 0 111.414-1.414l2.793 2.793 6.793-6.793a1 1 0 011.414 0z" clipRule="evenodd" />
    </svg>
  );
}

function XIcon({ className }) {
  return (
    <svg viewBox="0 0 20 20" fill="currentColor" className={className} aria-hidden="true">
      <path fillRule="evenodd" d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z" clipRule="evenodd" />
    </svg>
  );
}

function WarningIcon({ className }) {
  return (
    <svg viewBox="0 0 20 20" fill="currentColor" className={className} aria-hidden="true">
      <path fillRule="evenodd" d="M8.257 3.099c.765-1.36 2.72-1.36 3.486 0l6.28 11.18c.75 1.335-.213 2.98-1.742 2.98H3.72c-1.53 0-2.492-1.645-1.743-2.98l6.28-11.18zM11 14a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V7a1 1 0 00-1-1z" clipRule="evenodd" />
    </svg>
  );
}

function StepIcon({ state, stepNumber }) {
  if (state === "complete") return <CheckIcon className="h-4 w-4 text-emerald-950" />;
  if (state === "failed") return <XIcon className="h-4 w-4 text-rose-950" />;
  return <span className="text-xs font-bold">{stepNumber}</span>;
}

function stepCircleClasses(state) {
  switch (state) {
    case "complete": return "border-emerald-400 bg-emerald-400 text-emerald-950";
    case "active": return "border-cyan-400 bg-cyan-500/20 text-cyan-300 shadow-[0_0_14px_rgba(34,211,238,0.6)] animate-pulse";
    case "failed": return "border-rose-400 bg-rose-400 text-rose-950";
    default: return "border-slate-700 bg-slate-900 text-slate-500";
  }
}

function connectorClasses(state) {
  if (state === "complete") return "bg-emerald-400/70";
  if (state === "failed") return "bg-gradient-to-r from-emerald-400/70 to-rose-400/70";
  if (state === "active") return "bg-gradient-to-r from-emerald-400/70 to-slate-700";
  return "bg-slate-700";
}

export default function PipelineTracker({ status, retryCount = 0, findingsCount = 0, timings = {}, currentAction = "" }) {
  const retryBadgeText = formatRetryBadge(retryCount);
  const escalated = isEscalated(status);

  const [elapsedActiveTime, setElapsedActiveTime] = useState(0);
  const activeIndex = getActiveStepIndex(status);

  useEffect(() => {
    let interval = null;
    if (activeIndex !== -1 && !isTerminalSuccess(status) && !isTerminalFailure(status)) {
      setElapsedActiveTime(0);
      interval = setInterval(() => {
        setElapsedActiveTime((prev) => prev + 1);
      }, 1000);
    }
    return () => {
      if (interval) clearInterval(interval);
    };
  }, [activeIndex, status]);

  return (
    <div className={["w-full rounded-lg border bg-slate-900 p-5 shadow-[0_0_25px_rgba(6,182,212,0.08)] transition-colors duration-300", escalated ? "border-rose-500/70 animate-pulse shadow-[0_0_25px_rgba(244,63,94,0.35)]" : "border-cyan-900/60"].join(" ")}>
      <div className="mb-5 flex items-center justify-between border-b border-cyan-900/40 pb-3">
        <div className="flex items-center gap-2">
          <span className={["inline-block h-2 w-2 rounded-full", escalated ? "bg-rose-400 shadow-[0_0_8px_rgba(244,63,94,0.9)] animate-ping" : "bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.9)] animate-pulse"].join(" ")} />
          <h2 className="font-mono text-sm font-semibold uppercase tracking-widest text-cyan-300">Raven CRS Pipeline</h2>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-widest text-slate-500">{findingsCount} finding{findingsCount === 1 ? "" : "s"} detected</span>
      </div>

      <div className="mb-4 flex items-center justify-between gap-3 rounded-md border border-cyan-500/30 bg-cyan-950/20 px-4 py-2.5">
        <div className="flex items-center gap-2.5 min-w-0 flex-1">
          <span className="h-2 w-2 shrink-0 animate-ping rounded-full bg-cyan-400" />
          <p className="font-mono text-xs text-cyan-200 truncate">
            {currentAction || "Initializing autonomous pipeline..."}
          </p>
        </div>
        <span className="shrink-0 font-mono text-xs font-bold text-cyan-400">
          {elapsedActiveTime}s
        </span>
      </div>

      {escalated && (
        <div className="mb-4 flex items-center gap-2 rounded-md border border-rose-500/60 bg-rose-950/40 px-4 py-2.5">
          <WarningIcon className="h-5 w-5 shrink-0 text-rose-400" />
          <span className="font-mono text-xs font-semibold uppercase tracking-wide text-rose-300">Human Intervention Required — Remediation Escalated</span>
        </div>
      )}

      {retryBadgeText && (
        <div className={["mb-4 flex items-center gap-2 rounded-md border px-4 py-2.5", escalated ? "border-rose-500/50 bg-rose-950/30" : "border-amber-500/50 bg-amber-950/30"].join(" ")}>
          <span className={["inline-block h-2 w-2 shrink-0 rounded-full animate-pulse", escalated ? "bg-rose-400" : "bg-amber-400"].join(" ")} />
          <span className={["font-mono text-xs font-semibold uppercase tracking-wide", escalated ? "text-rose-300" : "text-amber-300"].join(" ")}>{retryBadgeText}</span>
        </div>
      )}

      <div className="flex items-start">
        {STEPS.map((step, index) => {
          const state = getStepState(index, status);
          const isLast = index === STEPS.length - 1;
          const hasTiming = timings[step.key] !== undefined;

          return (
            <React.Fragment key={step.key}>
              <div className="flex flex-col items-center">
                <div className={["flex h-9 w-9 items-center justify-center rounded-full border-2 transition-all duration-300", stepCircleClasses(state)].join(" ")}>
                  <StepIcon state={state} stepNumber={index + 1} />
                </div>
                <span className={["mt-2 font-mono text-[10px] uppercase tracking-widest", state === "active" ? "text-cyan-300" : state === "complete" ? "text-emerald-400" : state === "failed" ? "text-rose-400" : "text-slate-600"].join(" ")}>
                  {step.label}
                </span>

                {hasTiming && (
                  <span className="mt-1 font-mono text-[9px] text-emerald-400/90 font-semibold">
                    [ {timings[step.key].toFixed(1)}s ]
                  </span>
                )}
              </div>

              {!isLast && (
                <div className="mt-4 h-0.5 flex-1 mx-1">
                  <div className={["h-full w-full rounded-full transition-colors duration-300", connectorClasses(state)].join(" ")} />
                </div>
              )}
            </React.Fragment>
          );
        })}
      </div>
    </div>
  );
}