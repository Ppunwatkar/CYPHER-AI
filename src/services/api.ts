/** Small fetch wrapper for the FastAPI backend at /api/v1 (proxied by Vite in dev). */

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

export async function api<T>(path: string, init: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method: init.method ?? 'GET',
      credentials: 'include',
      signal: init.signal,
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        ...(init.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    });
  } catch {
    throw new ApiError('The backend could not be reached.', 0);
  }
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    const msg =
      (typeof data?.detail === 'string' && data.detail) ||
      data?.error?.message ||
      (res.status >= 500 && !data ? 'The backend could not be reached.' : `Request failed (${res.status}).`);
    throw new ApiError(msg, data ? res.status : 0);
  }
  return data as T;
}

export interface ConnectorState {
  name: string;
  kind: string;
  state: 'ready' | 'not_configured' | 'disabled';
  note: string;
}

export interface BackendStatus {
  checked: boolean;
  online: boolean;
  ai: boolean;
  model?: string;
  connectors: ConnectorState[];
}

export async function probeBackend(): Promise<BackendStatus> {
  try {
    const s = await api<{ ai: boolean; model: string; connectors: ConnectorState[] }>('/copilot/status');
    return { checked: true, online: true, ai: s.ai, model: s.model, connectors: s.connectors };
  } catch {
    return { checked: true, online: false, ai: false, connectors: [] };
  }
}
