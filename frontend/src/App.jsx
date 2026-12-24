import React, { useCallback, useEffect, useState } from "react";
import FileUpload from "./components/FileUpload";
import PipelineTracker from "./components/PipelineTracker";
import FindingCard from "./components/FindingCard";
import DiffViewer from "./components/DiffViewer";
import { checkHealth, runPipeline } from "./services/api";

const FALLBACK_MODEL_NAME = "openai/gpt-oss-120b";

function getActiveRecord(pipelineResponse, activeRecordIndex) {
  const records = pipelineResponse?.records;
  if (!Array.isArray(records) || records.length === 0) return null;
  const clamped = Math.min(Math.max(activeRecordIndex, 0), records.length - 1);
  return records[clamped] ?? null;
}

function getTrackerProps(pipelineResponse, activeRecord) {
  return {
    status: activeRecord?.status ?? "PENDING",
    retryCount: activeRecord?.retry_count ?? 0,
    findingsCount: pipelineResponse?.total_findings ?? 0,
    currentAction: pipelineResponse?.current_action ?? "",
  };
}

function ConnectionBadge({ healthState, model }) {
  const config = {
    checking: { dot: "bg-slate-500 animate-pulse", ring: "border-slate-700", label: "Checking link..." },
    online: {
      dot: "bg-emerald-400 animate-pulse shadow-[0_0_8px_rgba(52,211,153,0.9)]",
      ring: "border-emerald-500/50",
      label: "Backend Online",
    },
    offline: {
      dot: "bg-rose-400 animate-pulse shadow-[0_0_8px_rgba(244,63,94,0.9)]",
      ring: "border-rose-500/50",
      label: "Backend Unreachable",
    },
  }[healthState];

  return (
    <div className={["flex items-center gap-2 rounded-full border bg-slate-900/60 px-3 py-1.5", config.ring].join(" ")}>
      <span className={["h-2 w-2 rounded-full", config.dot].join(" ")} />
      <span className="font-mono text-[10px] uppercase tracking-widest text-slate-300">{config.label}</span>
      <span className="text-slate-600">|</span>
      <span className="font-mono text-[10px] uppercase tracking-widest text-cyan-400">{model}</span>
    </div>
  );
}

function EmptyState() {
  return (
    <div className="flex h-full min-h-[24rem] w-full flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center">
      <span className="mb-3 inline-block h-2.5 w-2.5 animate-pulse rounded-full bg-cyan-500/60 shadow-[0_0_10px_rgba(34,211,238,0.6)]" />
      <p className="font-mono text-sm uppercase tracking-widest text-slate-500">Awaiting target ingestion...</p>
      <p className="mt-2 max-w-sm font-mono text-xs text-slate-600">
        Paste or drop source code on the left panel and run the CRS to begin autonomous detection and remediation.
      </p>
    </div>
  );
}

function ErrorBanner({ message, onDismiss }) {
  return (
    <div className="flex items-start justify-between gap-3 rounded-lg border border-rose-500/60 bg-rose-950/40 px-4 py-3">
      <div className="flex items-start gap-2">
        <span className="mt-0.5 inline-block h-2 w-2 shrink-0 rounded-full bg-rose-400" />
        <p className="font-mono text-xs text-rose-300">{message}</p>
      </div>
      <button
        type="button"
        onClick={onDismiss}
        className="shrink-0 font-mono text-xs text-rose-400 underline decoration-dotted hover:text-rose-300"
      >
        dismiss
      </button>
    </div>
  );
}

function FindingSelector({ records, activeIndex, onSelect }) {
  return (
    <div className="flex flex-wrap gap-2">
      {records.map((record, index) => {
        const isActive = index === activeIndex;
        const severity = (record.finding?.severity || "").toUpperCase();
        const dotColor =
          severity === "HIGH" || severity === "CRITICAL"
            ? "bg-rose-400"
            : severity === "MEDIUM"
            ? "bg-amber-400"
            : severity === "LOW" || severity === "INFO"
            ? "bg-cyan-400"
            : "bg-slate-500";

        return (
          <button
            key={record.finding?.finding_id || index}
            type="button"
            onClick={() => onSelect(index)}
            className={[
              "flex items-center gap-2 rounded-md border px-3 py-1.5 font-mono text-[11px] uppercase tracking-wide transition-colors duration-150",
              isActive
                ? "border-cyan-400/70 bg-cyan-500/10 text-cyan-300"
                : "border-slate-700 bg-slate-900 text-slate-400 hover:border-slate-600 hover:text-slate-300",
            ].join(" ")}
          >
            <span className={["h-1.5 w-1.5 rounded-full", dotColor].join(" ")} />
            {record.finding?.title || `Finding ${index + 1}`}
          </button>
        );
      })}
    </div>
  );
}

export default function App() {
  const [isLoading, setIsLoading] = useState(false);
  const [pipelineResponse, setPipelineResponse] = useState(null);
  const [activeRecordIndex, setActiveRecordIndex] = useState(0);
  const [error, setError] = useState(null);
  const [healthState, setHealthState] = useState("checking");
  const [configuredModel, setConfiguredModel] = useState(FALLBACK_MODEL_NAME);

  useEffect(() => {
    let cancelled = false;
    checkHealth()
      .then((health) => {
        if (cancelled) return;
        setHealthState(health?.ollama_reachable ? "online" : "offline");
        if (health?.configured_model) setConfiguredModel(health.configured_model);
      })
      .catch(() => {
        if (!cancelled) setHealthState("offline");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleSubmit = useCallback(async (codeString, useSemgrep) => {
    setIsLoading(true);
    setError(null);
    setPipelineResponse(null);
    setActiveRecordIndex(0);
    try {
      await runPipeline(codeString, useSemgrep, (liveData) => {
        setPipelineResponse(liveData);
        const recs = liveData?.records;
        if (Array.isArray(recs) && recs.length > 0) {
          const activeIdx = recs.findIndex(
            (r) => r.status === "REASONING_IN_PROGRESS" || r.status === "VERIFYING" || r.status === "PATCH_GENERATED"
          );
          if (activeIdx !== -1) {
            setActiveRecordIndex(activeIdx);
          } else {
            setActiveRecordIndex(recs.length - 1);
          }
        }
      });
    } catch (err) {
      setError(err?.message || "Pipeline run failed for an unknown reason.");
    } finally {
      setIsLoading(false);
    }
  }, []);

  const records = pipelineResponse?.records ?? [];
  const activeRecord = getActiveRecord(pipelineResponse, activeRecordIndex);
  const trackerProps = getTrackerProps(pipelineResponse, activeRecord);
  const patchDiff = activeRecord?.reasoning?.patch_diff ?? "";

  return (
    <div className="min-h-screen w-full bg-slate-950 text-slate-200">
      <header className="sticky top-0 z-10 border-b border-cyan-900/40 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-6 py-4">
          <div className="flex items-center gap-3">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-cyan-400 shadow-[0_0_10px_rgba(34,211,238,0.9)]" />
            <h1 className="font-mono text-base font-bold uppercase tracking-widest text-cyan-300">
              AI Cyber Kavach <span className="text-slate-600">//</span>{" "}
              <span className="text-slate-400">Autonomous CRS</span>
            </h1>
          </div>
          <ConnectionBadge healthState={healthState} model={configuredModel} />
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-8">
        {error && (
          <div className="mb-6">
            <ErrorBanner message={error} onDismiss={() => setError(null)} />
          </div>
        )}

        <div className="flex flex-col gap-6 lg:flex-row">
          <div className="w-full lg:w-5/12">
            <FileUpload onSubmit={handleSubmit} isLoading={isLoading} />
          </div>

          <div className="w-full lg:w-7/12">
            {!pipelineResponse ? (
              <EmptyState />
            ) : (
              <div className="flex flex-col gap-6">
                <PipelineTracker
                  status={trackerProps.status}
                  retryCount={trackerProps.retryCount}
                  findingsCount={trackerProps.findingsCount}
                  timings={activeRecord?.timings || {}}
                  currentAction={trackerProps.currentAction}
                />

                {records.length > 1 && (
                  <FindingSelector records={records} activeIndex={activeRecordIndex} onSelect={setActiveRecordIndex} />
                )}

                {activeRecord?.finding ? (
                  <FindingCard finding={activeRecord.finding} record={activeRecord} />
                ) : isLoading ? (
                  <div className="rounded-lg border border-cyan-900/40 bg-slate-900/40 p-6 text-center font-mono text-xs text-cyan-400 animate-pulse">
                    Scanning target source code for vulnerability vectors...
                  </div>
                ) : (
                  <div className="rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-6 text-center font-mono text-xs text-slate-500">
                    No vulnerabilities were detected in the submitted source.
                  </div>
                )}

                {activeRecord?.reasoning && <DiffViewer patchDiff={patchDiff} />}
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}