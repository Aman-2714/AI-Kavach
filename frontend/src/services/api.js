import axios from "axios";

const API_BASE_URL = "http://127.0.0.1:2714";

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 300000,
});

function toReadableError(error, fallbackAction) {
  if (axios.isAxiosError(error)) {
    if (error.code === "ECONNABORTED") {
      return new Error(`${fallbackAction} timed out after ${apiClient.defaults.timeout / 1000}s.`);
    }
    if (error.response) {
      const { status, data } = error.response;
      const backendDetail =
        (data && typeof data === "object" && (data.detail || data.message)) ||
        (typeof data === "string" ? data : null);
      const detailText = backendDetail
        ? typeof backendDetail === "string"
          ? backendDetail
          : JSON.stringify(backendDetail)
        : error.response.statusText || "Unknown server error";
      return new Error(`${fallbackAction} failed (HTTP ${status}): ${detailText}`);
    }
    if (error.request) {
      return new Error(`${fallbackAction} failed: could not reach the backend.`);
    }
  }
  return new Error(`${fallbackAction} failed: ${error?.message || String(error)}`);
}

export async function checkHealth() {
  try {
    const response = await apiClient.get("/health");
    return response.data;
  } catch (error) {
    throw toReadableError(error, "Health check");
  }
}

export async function scanCode(codeString, useSemgrep = true) {
  try {
    const formData = new FormData();
    formData.append("source_code", codeString);
    formData.append("use_semgrep", useSemgrep);
    const response = await apiClient.post("/api/scan", formData);
    return response.data;
  } catch (error) {
    throw toReadableError(error, "Scan");
  }
}

/**
 * Runs the full Raven CRS pipeline using Server-Sent Events (SSE).
 * Fires the `onProgress` callback every time the backend yields a status update.
 */
export async function runPipeline(codeString, useSemgrep = true, onProgress) {
  try {
    const formData = new FormData();
    formData.append("source_code", codeString);
    formData.append("use_semgrep", useSemgrep);

    const response = await fetch(`${API_BASE_URL}/api/pipeline`, {
      method: "POST",
      body: formData,
    });

    if (!response.ok) {
      throw new Error(`Pipeline run failed (HTTP ${response.status}): ${response.statusText}`);
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split("\n\n");
      buffer = parts.pop(); 

      for (const part of parts) {
        if (part.startsWith("data: ")) {
          const jsonStr = part.substring(6);
          try {
            const data = JSON.parse(jsonStr);
            if (onProgress) onProgress(data);
          } catch (e) {
            console.error("Error parsing SSE JSON chunk:", e);
          }
        }
      }
    }
  } catch (error) {
    throw toReadableError(error, "Pipeline run");
  }
}

export default apiClient;