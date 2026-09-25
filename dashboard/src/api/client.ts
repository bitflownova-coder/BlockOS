// REST client (docs/08 section 2). All response types come from the generated schema.d.ts (docs/14 section 5).
import type { components } from "./schema";

export type Schemas = components["schemas"];

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public correlationId: string,
    public details: Record<string, unknown>,
  ) {
    super(message);
  }
}

let token: string | null = null;
let onUnauthorized: () => void = () => {};

export function setToken(value: string | null): void {
  token = value;
}

export function getToken(): string | null {
  return token;
}

export function setUnauthorizedHandler(handler: () => void): void {
  onUnauthorized = handler;
}

interface RequestOptions {
  method?: "GET" | "POST" | "PATCH";
  body?: unknown;
  idempotencyKey?: string;
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.idempotencyKey) headers["Idempotency-Key"] = options.idempotencyKey;
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method: options.method ?? "GET",
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    throw new ApiError(0, "BLK-DB-001", "Cannot reach the BlockOS backend", "", {});
  }
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  const data: unknown = text ? JSON.parse(text) : null;
  if (!response.ok) {
    const err = (data ?? {}) as Partial<Schemas["ErrorOut"]>;
    const error = new ApiError(
      response.status,
      err.code ?? `HTTP-${response.status}`,
      err.message ?? response.statusText,
      err.correlationId ?? response.headers.get("X-Correlation-Id") ?? "",
      (err.details as Record<string, unknown>) ?? {},
    );
    if (response.status === 401) onUnauthorized();
    throw error;
  }
  return data as T;
}

export function newIdempotencyKey(): string {
  return crypto.randomUUID();
}

export interface Download {
  blob: Blob;
  sha256: string | null; // the server's X-BlockOS-SHA256 (it re-hashed the file before serving it)
  fileName: string;
}

/** Authenticated file download (API-RPT-03): the browser cannot attach the bearer token to a plain link. */
export async function download(path: string): Promise<Download> {
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await fetch(`/api/v1${path}`, { headers });
  if (!response.ok) {
    const data = (await response.json().catch(() => ({}))) as Partial<Schemas["ErrorOut"]>;
    throw new ApiError(
      response.status,
      data.code ?? `HTTP-${response.status}`,
      data.message ?? response.statusText,
      data.correlationId ?? "",
      (data.details as Record<string, unknown>) ?? {},
    );
  }
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = /filename="([^"]+)"/.exec(disposition);
  return {
    blob: await response.blob(),
    sha256: response.headers.get("X-BlockOS-SHA256"),
    fileName: match?.[1] ?? "download",
  };
}

/** SHA-256 of a file or blob in the browser (WebCrypto), as 0x-prefixed lowercase hex (SCR-19 "Verify file"). */
export async function sha256Hex(data: Blob): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", await data.arrayBuffer());
  return (
    "0x" +
    Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
  );
}
