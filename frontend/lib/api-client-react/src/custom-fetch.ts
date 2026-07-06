// Vite replaces import.meta.env at build time; the main tsconfig includes vite/client types.
export const BACKEND_URL: string =
  (import.meta.env as Record<string, string | undefined>).VITE_BACKEND_URL ??
  "http://localhost:8000";

let _token: string | null = null;
export function setAuthToken(token: string | null) {
  _token = token;
}
export function getAuthToken() {
  return _token;
}

export async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const url = `${BACKEND_URL}${path}`;
  const res = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(_token ? { Authorization: `Bearer ${_token}` } : {}),
      ...(options?.headers ?? {}),
    },
  });
  if (!res.ok) {
    const err: unknown = await res.json().catch(() => ({ message: res.statusText }));
    let msg = `HTTP ${res.status}`;
    if (typeof err === "object" && err !== null) {
      const obj = err as Record<string, unknown>;
      if (typeof obj.message === "string") {
        // Flat shape: { message: "..." }
        msg = obj.message;
      } else if (typeof obj.detail === "string") {
        // FastAPI's default shape for plain-string HTTPException details
        msg = obj.detail;
      } else if (
        typeof obj.detail === "object" &&
        obj.detail !== null &&
        typeof (obj.detail as Record<string, unknown>).message === "string"
      ) {
        // FastAPI's shape when detail={"error": ..., "message": ...} is used,
        // e.g. consent_required, tools_required, invalid_target_url
        msg = String((obj.detail as Record<string, unknown>).message);
      }
    }
    throw new Error(msg);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}