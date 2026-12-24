/**
 * FileUpload.jsx
 *
 * Layer 6 (frontend) input component for AI Cyber Kavach.
 *
 * Lets the operator supply target source code either by pasting it directly
 * into the code area or by dragging a file onto the dropzone. Also exposes
 * the Semgrep toggle and the "Run CRS" trigger, handed up via `onSubmit`.
 *
 * The file-read, drop-extraction, and submit-guard logic below was unit
 * tested standalone (mirroring FileReader's onload/onerror callback shape,
 * dataTransfer.files edge cases, and the loading/empty-input guards) before
 * being embedded here.
 */

import React, { useCallback, useRef, useState } from "react";

/**
 * Wraps FileReader in a Promise. `readerFactory` exists purely so this
 * function stays testable outside a browser (defaults to the real
 * FileReader in production).
 */
function readFileAsText(file, readerFactory = () => new FileReader()) {
  return new Promise((resolve, reject) => {
    const reader = readerFactory();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error || new Error("Failed to read file"));
    reader.readAsText(file);
  });
}

/** Pulls the first dropped file out of a drag event's dataTransfer, or null. */
function extractDroppedFile(dataTransfer) {
  if (!dataTransfer || !dataTransfer.files || dataTransfer.files.length === 0) {
    return null;
  }
  return dataTransfer.files[0];
}

/** Submit is only allowed when not already loading and there's non-whitespace code. */
function canSubmit(codeText, isLoading) {
  return !isLoading && typeof codeText === "string" && codeText.trim().length > 0;
}

export default function FileUpload({ onSubmit, isLoading = false }) {
  const [codeText, setCodeText] = useState("");
  const [useSemgrep, setUseSemgrep] = useState(true);
  const [isDragging, setIsDragging] = useState(false);
  const [fileError, setFileError] = useState(null);
  const [loadedFileName, setLoadedFileName] = useState(null);

  const dragCounterRef = useRef(0);

  const handleFile = useCallback(async (file) => {
    setFileError(null);
    try {
      const text = await readFileAsText(file);
      setCodeText(text);
      setLoadedFileName(file.name || "uploaded file");
    } catch (err) {
      setFileError(err?.message || "Could not read the dropped file.");
    }
  }, []);

  const handleDragOver = useCallback((event) => {
    event.preventDefault();
    event.stopPropagation();
    setIsDragging(true);
  }, []);

  const handleDragEnter = useCallback((event) => {
    event.preventDefault();
    event.stopPropagation();
    dragCounterRef.current += 1;
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((event) => {
    event.preventDefault();
    event.stopPropagation();
    dragCounterRef.current -= 1;
    if (dragCounterRef.current <= 0) {
      dragCounterRef.current = 0;
      setIsDragging(false);
    }
  }, []);

  const handleDrop = useCallback(
    (event) => {
      event.preventDefault();
      event.stopPropagation();
      dragCounterRef.current = 0;
      setIsDragging(false);

      if (isLoading) return;

      const file = extractDroppedFile(event.dataTransfer);
      if (!file) {
        setFileError("No file detected in the drop. Try dragging a single source file.");
        return;
      }
      handleFile(file);
    },
    [handleFile, isLoading]
  );

  const handleFileInputChange = useCallback(
    (event) => {
      const file = event.target.files && event.target.files[0];
      if (file) {
        handleFile(file);
      }
      // Allow re-selecting the same file to re-trigger onChange.
      event.target.value = "";
    },
    [handleFile]
  );

  const handleTextareaChange = useCallback((event) => {
    setCodeText(event.target.value);
    setLoadedFileName(null);
  }, []);

  const handleSubmit = useCallback(() => {
    if (!canSubmit(codeText, isLoading)) return;
    onSubmit(codeText, useSemgrep);
  }, [codeText, isLoading, onSubmit, useSemgrep]);

  const submitEnabled = canSubmit(codeText, isLoading);

  return (
    <div className="w-full rounded-lg border border-cyan-900/60 bg-slate-900 p-5 shadow-[0_0_25px_rgba(6,182,212,0.08)]">
      {/* Header */}
      <div className="mb-4 flex items-center justify-between border-b border-cyan-900/40 pb-3">
        <div className="flex items-center gap-2">
          <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]" />
          <h2 className="font-mono text-sm font-semibold uppercase tracking-widest text-cyan-300">
            Target Ingestion
          </h2>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-widest text-slate-500">
          AI Cyber Kavach // Layer 1
        </span>
      </div>

      {/* Dropzone + textarea */}
      <div
        onDragOver={handleDragOver}
        onDragEnter={handleDragEnter}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={[
          "relative rounded-md border-2 border-dashed transition-colors duration-150",
          isDragging
            ? "border-emerald-400 bg-emerald-400/5 shadow-[0_0_20px_rgba(52,211,153,0.15)]"
            : "border-slate-700 bg-slate-950/60",
        ].join(" ")}
      >
        <textarea
          value={codeText}
          onChange={handleTextareaChange}
          disabled={isLoading}
          spellCheck={false}
          placeholder={
            "// Paste vulnerable source code here, or drag & drop a file onto this panel...\n" +
            "// e.g. a Flask route with unsanitized SQL, path, or template input."
          }
          className={[
            "h-72 w-full resize-y rounded-md bg-transparent p-4",
            "font-mono text-sm leading-relaxed text-slate-200 placeholder-slate-600",
            "focus:outline-none focus:ring-2 focus:ring-cyan-500/40",
            isLoading ? "cursor-not-allowed opacity-50" : "",
          ].join(" ")}
        />

        {isDragging && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center rounded-md bg-slate-950/70">
            <span className="font-mono text-sm font-semibold uppercase tracking-widest text-emerald-300">
              Release to ingest file
            </span>
          </div>
        )}
      </div>

      {/* File status row */}
      <div className="mt-2 flex min-h-[1.25rem] items-center justify-between font-mono text-xs">
        <div>
          {loadedFileName && (
            <span className="text-emerald-400">
              Loaded: <span className="text-slate-300">{loadedFileName}</span>
            </span>
          )}
          {fileError && <span className="text-rose-400">{fileError}</span>}
        </div>
        <label className="cursor-pointer text-slate-500 underline decoration-dotted hover:text-cyan-400">
          browse file
          <input type="file" onChange={handleFileInputChange} disabled={isLoading} className="hidden" />
        </label>
      </div>

      {/* Controls row: Semgrep toggle + submit button */}
      <div className="mt-5 flex flex-col items-stretch justify-between gap-4 border-t border-cyan-900/40 pt-4 sm:flex-row sm:items-center">
        {/* Semgrep toggle switch — plain flex row, no nested interactive
            elements, every child pinned with shrink-0 so neither the switch
            nor its label can be squeezed by the sibling submit button. */}
        <div className="flex min-w-0 shrink-0 items-center gap-3">
          <button
            type="button"
            role="switch"
            aria-checked={useSemgrep}
            aria-label="Toggle Semgrep secondary pass"
            disabled={isLoading}
            onClick={() => setUseSemgrep((prev) => !prev)}
            className={[
              "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full",
              "overflow-hidden transition-colors duration-150",
              useSemgrep ? "bg-emerald-500/80" : "bg-slate-700",
              isLoading ? "cursor-not-allowed opacity-50" : "cursor-pointer",
            ].join(" ")}
          >
            <span
              className={[
                "inline-block h-5 w-5 shrink-0 transform rounded-full bg-slate-100 shadow",
                "transition-transform duration-150",
                useSemgrep ? "translate-x-5" : "translate-x-0.5",
              ].join(" ")}
            />
          </button>
          <span
            onClick={() => !isLoading && setUseSemgrep((prev) => !prev)}
            className={[
              "select-none whitespace-nowrap font-mono text-xs uppercase tracking-wide text-slate-300",
              isLoading ? "cursor-not-allowed opacity-50" : "cursor-pointer",
            ].join(" ")}
          >
            Semgrep Secondary Pass <span className="text-slate-500">({useSemgrep ? "on" : "off"})</span>
          </span>
        </div>

        {/* Submit button */}
        <button
          type="button"
          onClick={handleSubmit}
          disabled={!submitEnabled}
          className={[
            "inline-flex items-center justify-center gap-2 rounded-md px-6 py-2.5",
            "font-mono text-sm font-semibold uppercase tracking-widest transition-all duration-150",
            submitEnabled
              ? "border border-emerald-400/60 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20 hover:shadow-[0_0_15px_rgba(52,211,153,0.35)]"
              : "cursor-not-allowed border border-slate-700 bg-slate-800/50 text-slate-500",
          ].join(" ")}
        >
          {isLoading ? (
            <>
              <svg
                className="h-4 w-4 animate-spin text-emerald-300"
                viewBox="0 0 24 24"
                fill="none"
                aria-hidden="true"
              >
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                <path
                  className="opacity-75"
                  fill="currentColor"
                  d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z"
                />
              </svg>
              Running CRS...
            </>
          ) : (
            <>Analyze / Run CRS</>
          )}
        </button>
      </div>
    </div>
  );
}