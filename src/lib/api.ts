import type {
  ActorRole,
  FixtureSummary,
  IntelStatusResponse,
  LiveIntelLookupResponse,
  QaRun,
  QaRunDetailResponse,
  ReputationMode,
  RunComparisonResponse,
  SourceMode,
  VolumeTelemetryResponse,
} from '../shared/types';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export function fetchIntelStatus(): Promise<IntelStatusResponse> {
  return requestJson<IntelStatusResponse>('/api/intel/status');
}

export function fetchVolumeTelemetry(liveTick = false): Promise<VolumeTelemetryResponse> {
  return requestJson<VolumeTelemetryResponse>(
    `/api/telemetry/volume-24h${liveTick ? '?tick=1' : ''}`
  );
}

export function fetchRuns(): Promise<{ runs: QaRun[] }> {
  return requestJson<{ runs: QaRun[] }>('/api/runs');
}

export function fetchRunDetail(id: string): Promise<QaRunDetailResponse> {
  return requestJson<QaRunDetailResponse>(`/api/runs/${encodeURIComponent(id)}`);
}

export function fetchFixtures(): Promise<{ fixtures: FixtureSummary[] }> {
  return requestJson<{ fixtures: FixtureSummary[] }>('/api/fixtures');
}

export function createQaRun(
  payload: {
    sourceMode: SourceMode;
    platform: QaRun['platform'];
    campaignId: string;
    campaignName: string;
    assetId: string;
    revisionId: string;
    variant: string;
    owner: string;
    expectedSender?: string;
    expectedTrackingHost?: string;
    reputationMode?: ReputationMode;
    fixtureId?: string;
    rawEml?: string;
    simulateFault?: 'timeout' | 'engine_error' | null;
  },
  role: ActorRole
): Promise<QaRunDetailResponse> {
  return requestJson<QaRunDetailResponse>('/api/runs', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-actor-role': role,
    },
    body: JSON.stringify(payload),
  });
}

export async function uploadEmlForRun(
  runId: string,
  file: File,
  reputationMode: ReputationMode
): Promise<QaRunDetailResponse> {
  const form = new FormData();
  form.append('eml', file);
  form.append('reputationMode', reputationMode);
  const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/upload`, {
    method: 'POST',
    body: form,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Upload failed (${res.status})`);
  }
  return data as QaRunDetailResponse;
}

export function simulateReceipt(
  runId: string,
  payload: { fixtureId?: string; rawEml?: string; reputationMode?: ReputationMode }
): Promise<QaRunDetailResponse> {
  return requestJson<QaRunDetailResponse>(`/api/runs/${encodeURIComponent(runId)}/simulate-receipt`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function rescanRun(
  runId: string,
  reputationMode: ReputationMode,
  simulateFault?: 'timeout' | 'engine_error' | null
): Promise<QaRunDetailResponse> {
  return requestJson<QaRunDetailResponse>(`/api/runs/${encodeURIComponent(runId)}/rescan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reputationMode, simulateFault }),
  });
}

export function approveRun(
  runId: string,
  note: string,
  role: ActorRole
): Promise<QaRunDetailResponse> {
  return requestJson<QaRunDetailResponse>(`/api/runs/${encodeURIComponent(runId)}/approve`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-actor-role': role,
    },
    body: JSON.stringify({ note }),
  });
}

export function revokeRunApproval(
  runId: string,
  note: string,
  role: ActorRole
): Promise<QaRunDetailResponse> {
  return requestJson<QaRunDetailResponse>(`/api/runs/${encodeURIComponent(runId)}/revoke`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-actor-role': role,
    },
    body: JSON.stringify({ note }),
  });
}

export function compareRuns(targetId: string, baselineId: string): Promise<RunComparisonResponse> {
  return requestJson<RunComparisonResponse>(
    `/api/compare?target=${encodeURIComponent(targetId)}&baseline=${encodeURIComponent(baselineId)}`
  );
}

export function lookupThreatIntel(
  target: string,
  mode: ReputationMode
): Promise<LiveIntelLookupResponse> {
  return requestJson<LiveIntelLookupResponse>('/api/intel/lookup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, mode }),
  });
}
