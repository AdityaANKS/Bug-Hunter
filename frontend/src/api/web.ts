import type {
  ConfigView,
  ConstraintAuditView,
  ConfigUpdateRequest,
  CoverageSummary,
  MCPDiagnosticsView,
  ModelPoolEntry,
  ReportFormat,
  ReportListItem,
  ReportContentView,
  SandboxCommandResult,
  SandboxSession,
  TargetPreviewView,
  TargetSnapshotView,
  TargetStateDiffView,
  TargetView,
  TaskCommand,
  TaskEvent,
  TaskOptions,
  TaskRecord,
} from "../types/api";

async function requestJson<T>(input: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(input, {
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
      ...init,
    });
  } catch {
    throw new Error("Unable to reach the BugHunter backend API. Start `bughunter web` and reconnect.");
  }

  if (!response.ok) {
    const detail = await readErrorDetail(response);
    throw new Error(
      detail
        ? `Request failed (${response.status}): ${detail}`
        : `Request failed (${response.status}). Try again or open advanced diagnostics.`,
    );
  }

  try {
    return await response.json() as T;
  } catch {
    throw new Error("The backend API returned non-JSON content. Confirm the backend was started with `bughunter web`.");
  }
}

async function readErrorDetail(response: Response): Promise<string> {
  try {
    const contentType = response.headers.get("content-type") ?? "";
    if (contentType.includes("application/json")) {
      const payload = await response.json() as { detail?: unknown; message?: unknown; error?: unknown; code?: unknown };
      const rawDetail = payload.detail ?? payload.message ?? payload.error;
      const code = payload.code;
      const detailStr = stringifyErrorValue(rawDetail);
      if (code) {
        return `[${stringifyErrorValue(code)}] ${detailStr}`;
      }
      return summarizeErrorDetail(detailStr);
    }
    const text = await response.text();
    if (text) {
      return summarizeErrorDetail(text);
    }
    return `Request failed with status ${response.status}`;
  } catch {
    return `Request failed with status ${response.status}`;
  }
}

function summarizeErrorDetail(value: string): string {
  const normalized = value
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!normalized) return "";
  if (normalized.length <= 240) return normalized;
  return `${normalized.slice(0, 240)}...`;
}

function stringifyErrorValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (value == null) return "";
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function getConfig(): Promise<ConfigView> {
  return requestJson<ConfigView>("/api/config");
}

export function getMcpDiagnostics(): Promise<MCPDiagnosticsView> {
  return requestJson<MCPDiagnosticsView>("/api/mcp");
}

export function getConstraintAudit(): Promise<ConstraintAuditView> {
  return requestJson<ConstraintAuditView>("/api/constraint-audit");
}

export function updateConfig(payload: ConfigUpdateRequest): Promise<ConfigView> {
  return requestJson<ConfigView>("/api/config", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function getModelPool(): Promise<ModelPoolEntry[]> {
  return requestJson<ModelPoolEntry[]>("/api/models/pool");
}

export function updateModelPool(pool: ModelPoolEntry[]): Promise<ConfigView> {
  return requestJson<ConfigView>("/api/models/pool", {
    method: "POST",
    body: JSON.stringify({ pool }),
  });
}

export function getTasks(): Promise<TaskRecord[]> {
  return requestJson<TaskRecord[]>("/api/tasks");
}

export function getTargets(): Promise<TargetView[]> {
  return requestJson<TargetView[]>("/api/targets");
}

export function getTarget(target: string): Promise<TargetView> {
  return requestJson<TargetView>(`/api/targets/${encodeURIComponent(target)}`);
}

export function getTargetSnapshots(target: string): Promise<TargetSnapshotView[]> {
  return requestJson<TargetSnapshotView[]>(`/api/targets/${encodeURIComponent(target)}/snapshots`);
}

export function getTargetPreview(target: string): Promise<TargetPreviewView> {
  return requestJson<TargetPreviewView>(`/api/target-preview/${encodeURIComponent(target)}`);
}

export function getTargetDiff(target: string, fromSnapshotId: string, toSnapshotId?: string): Promise<TargetStateDiffView> {
  const params = new URLSearchParams({ from_snapshot_id: fromSnapshotId });
  if (toSnapshotId) {
    params.set("to_snapshot_id", toSnapshotId);
  }
  return requestJson<TargetStateDiffView>(`/api/target-diff/${encodeURIComponent(target)}?${params.toString()}`);
}

export function getReports(): Promise<ReportListItem[]> {
  return requestJson<ReportListItem[]>("/api/reports");
}

export function getReportContent(path: string): Promise<ReportContentView> {
  return requestJson<ReportContentView>(`/api/reports/content?path=${encodeURIComponent(path)}`);
}

export function getReportDownloadUrl(path: string): string {
  return `/api/reports/download?path=${encodeURIComponent(path)}`;
}

export function rollbackTarget(target: string, snapshotId: string): Promise<{ status: string; target: string; snapshot_id: string }> {
  return requestJson(`/api/targets/${encodeURIComponent(target)}/rollback`, {
    method: "POST",
    body: JSON.stringify({ snapshot_id: snapshotId }),
  });
}

export function clearTargetState(target: string): Promise<{ status: string; target: string }> {
  return requestJson(`/api/targets/${encodeURIComponent(target)}`, {
    method: "DELETE",
  });
}

export function generateTargetReport(
  target: string,
  reportFormat: ReportFormat = "markdown",
): Promise<{ status: string; path: string }> {
  return requestJson("/api/reports/target", {
    method: "POST",
    body: JSON.stringify({ target, report_format: reportFormat }),
  });
}

export function steerTask(taskId: string, message: string): Promise<{ status: string; task_id: string; message: string }> {
  return requestJson(`/api/tasks/${encodeURIComponent(taskId)}/steer`, {
    method: "POST",
    body: JSON.stringify({ message }),
  });
}

export function triageTargetFinding(
  target: string,
  findingId: string,
  status: "verified" | "rejected" | "pending" | "manual_review",
  note = "",
): Promise<{ status: string; finding: Record<string, unknown> }> {
  return requestJson(`/api/targets/${encodeURIComponent(target)}/findings/triage`, {
    method: "POST",
    body: JSON.stringify({ finding_id: findingId, status, note }),
  });
}

export function mergeTargetFindings(
  target: string,
  primaryId: string,
  duplicateIds: string[],
): Promise<{ status: string; finding: Record<string, unknown> }> {
  return requestJson(`/api/targets/${encodeURIComponent(target)}/findings/merge`, {
    method: "POST",
    body: JSON.stringify({ primary_id: primaryId, duplicate_ids: duplicateIds }),
  });
}

export function getTargetCoverage(target: string): Promise<CoverageSummary> {
  return requestJson<CoverageSummary>(`/api/targets/${encodeURIComponent(target)}/coverage`);
}

export function createTask(command: TaskCommand, target: string, resume: boolean, options: TaskOptions = {}): Promise<TaskRecord> {
  return requestJson<TaskRecord>("/api/tasks/run", {
    method: "POST",
    body: JSON.stringify({
      command,
      target,
      resume,
      options,
    }),
  });
}

export function stopTask(taskId: string): Promise<{ status: string; task_id: string }> {
  return requestJson(`/api/tasks/${taskId}/stop`, {
    method: "POST",
  });
}

export function openTaskStream(taskId: string, onEvent: (event: TaskEvent) => void): EventSource {
  const source = new EventSource(`/api/tasks/${taskId}/stream`);
  const handler = (message: MessageEvent<string>) => {
    try {
      const parsed = JSON.parse(message.data) as TaskEvent;
      onEvent(parsed);
    } catch {
      // Ignore malformed events.
    }
  };

  source.addEventListener("task_created", handler as EventListener);
  source.addEventListener("task_started", handler as EventListener);
  source.addEventListener("task_state_changed", handler as EventListener);
  source.addEventListener("task_steer", handler as EventListener);
  source.addEventListener("round_output", handler as EventListener);
  source.addEventListener("cycle_completed", handler as EventListener);
  source.addEventListener("task_completed", handler as EventListener);
  source.addEventListener("task_failed", handler as EventListener);
  source.addEventListener("task_stopped", handler as EventListener);
  source.onmessage = handler;
  return source;
}

// ── Sandbox API ────────────────────────────────────────────────────

export function getSandboxSessions(): Promise<SandboxSession[]> {
  return requestJson<SandboxSession[]>("/api/sandbox/status");
}

export function startSandbox(sessionId?: string): Promise<SandboxSession> {
  return requestJson<SandboxSession>("/api/sandbox/start", {
    method: "POST",
    body: JSON.stringify({ session_id: sessionId ?? null }),
  });
}

export function execSandboxCommand(
  sessionId: string,
  command: string,
  timeout = 30,
): Promise<SandboxCommandResult> {
  return requestJson<SandboxCommandResult>(`/api/sandbox/${sessionId}/exec`, {
    method: "POST",
    body: JSON.stringify({ command, timeout }),
  });
}

export function stopSandbox(sessionId: string): Promise<{ status: string; session_id: string }> {
  return requestJson(`/api/sandbox/${sessionId}/stop`, { method: "POST" });
}

// ── Skills & Proofs API ──────────────────────────────────────────────

export interface SkillsCategoriesView {
  total_skills: number;
  categories: Record<string, Array<{ name: string; title: string; description?: string; category: string }>>;
}

export interface SkillSearchResult {
  name: string;
  title: string;
  description: string;
  relevance_score: number;
}

export interface SkillPreviewView {
  found: boolean;
  name: string;
  content: string;
}

export interface ProofListItem {
  proof_id: string;
  target: string;
  finding_id: string;
  finding_summary: string;
  severity: string;
  vuln_type: string;
  evidence_count: number;
  total_raw_bytes_saved: number;
  assembled_at: string;
  has_timeline: boolean;
  path: string;
}

export interface ProofDetailView {
  found: boolean;
  proof_id: string;
  target: string;
  evidence: Record<string, any>;
  timeline: string;
  tool_outputs: Array<{ name: string; content: string }>;
  error?: string;
}

export function getSkills(): Promise<SkillsCategoriesView> {
  return requestJson<SkillsCategoriesView>("/api/skills");
}

export function searchSkills(query: string): Promise<SkillSearchResult[]> {
  return requestJson<SkillSearchResult[]>(`/api/skills/search?q=${encodeURIComponent(query)}`);
}

export function getSkillPreview(skillName: string): Promise<SkillPreviewView> {
  return requestJson<SkillPreviewView>(`/api/skills/preview/${encodeURIComponent(skillName)}`);
}

export function getProofs(target?: string): Promise<ProofListItem[]> {
  const url = target ? `/api/proofs?target=${encodeURIComponent(target)}` : "/api/proofs";
  return requestJson<ProofListItem[]>(url);
}

export function getProofDetail(target: string, proofId: string): Promise<ProofDetailView> {
  return requestJson<ProofDetailView>(`/api/proofs/${encodeURIComponent(target)}/${encodeURIComponent(proofId)}`);
}