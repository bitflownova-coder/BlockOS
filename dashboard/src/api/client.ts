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
