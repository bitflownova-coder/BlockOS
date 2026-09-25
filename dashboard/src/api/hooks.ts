// Data access hooks (docs/09 section 6): components never call fetch directly.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, newIdempotencyKey, type Schemas } from "./client";

type Page<T> = { items: T[]; nextCursor: string | null };

export const keys = {
  summary: ["summary"] as const,
  chain: ["chain-status"] as const,
  publishers: ["publishers"] as const,
  publisher: (id: string) => ["publisher", id] as const,
  history: (id: string) => ["publisher-history", id] as const,
  software: ["software"] as const,
  releases: (id: string) => ["software-releases", id] as const,
  queue: ["approval-queue"] as const,
  release: (key: string) => ["release", key] as const,
  graph: (publisher?: string) => ["trust-graph", publisher ?? "all"] as const,
  action: (id: string) => ["chain-action", id] as const,
  enrolments: (status: string) => ["enrolments", status] as const,
  alerts: (query: string) => ["alerts", query] as const,
  alert: (id: string) => ["alert", id] as const,
  verifications: (query: string) => ["verifications", query] as const,
  verification: (id: string) => ["verification", id] as const,
  devices: ["devices"] as const,
  device: (id: string) => ["device", id] as const,
  deviceSoftware: (id: string) => ["device-software", id] as const,
  heartbeats: (id: string) => ["device-heartbeats", id] as const,
};

/** Builds `?a=1&b=2` from defined, non-empty values. */
export function queryString(params: Record<string, string | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  const text = q.toString();
  return text ? `?${text}` : "";
}

export const useEnrollmentRequests = (status: string) =>
  useQuery({
    queryKey: keys.enrolments(status),
    queryFn: () =>
      api<Page<Schemas["EnrollmentRequestOut"]>>(`/devices/enrollment-requests${queryString({ status })}`),
  });

export const useAlerts = (filters: Record<string, string | undefined>) =>
  useQuery({
    queryKey: keys.alerts(queryString(filters)),
    queryFn: () => api<Page<Schemas["AlertOut"]>>(`/alerts${queryString(filters)}`),
  });

export const useAlert = (id: string | null) =>
  useQuery({
    queryKey: keys.alert(id ?? ""),
    queryFn: () => api<Schemas["AlertDetailOut"]>(`/alerts/${id}`),
    enabled: !!id,
  });

export const useVerifications = (filters: Record<string, string | undefined>) =>
  useQuery({
    queryKey: keys.verifications(queryString(filters)),
    queryFn: () => api<Page<Schemas["VerificationRecordOut"]>>(`/verifications${queryString(filters)}`),
  });

export const useVerification = (id: string | null) =>
  useQuery({
    queryKey: keys.verification(id ?? ""),
    queryFn: () => api<Schemas["VerificationRecordOut"]>(`/verifications/${id}`),
    enabled: !!id,
  });

export const useSummary = () =>
  useQuery({
    queryKey: keys.summary,
    queryFn: () => api<Schemas["SummaryOut"]>("/dashboard/summary"),
    refetchInterval: 15_000,
  });

export const useChainStatus = () =>
  useQuery({
    queryKey: keys.chain,
    queryFn: () => api<Schemas["ChainStatusOut"]>("/chain/status"),
    refetchInterval: 10_000,
  });

export const usePublishers = () =>
  useQuery({ queryKey: keys.publishers, queryFn: () => api<Page<Schemas["PublisherOut"]>>("/publishers") });

export const usePublisher = (id: string | null) =>
  useQuery({
    queryKey: keys.publisher(id ?? ""),
    queryFn: () => api<Schemas["PublisherDetailOut"]>(`/publishers/${encodeURIComponent(id ?? "")}`),
    enabled: !!id,
  });

export const usePublisherHistory = (id: string | null) =>
  useQuery({
    queryKey: keys.history(id ?? ""),
    queryFn: () => api<Page<Schemas["ChainEventOut"]>>(`/publishers/${encodeURIComponent(id ?? "")}/history`),
    enabled: !!id,
  });

export const useSoftwareList = () =>
  useQuery({ queryKey: keys.software, queryFn: () => api<Page<Schemas["SoftwareOut"]>>("/software") });

export const useSoftwareReleases = (id: string | null) =>
  useQuery({
    queryKey: keys.releases(id ?? ""),
    queryFn: () => api<Page<Schemas["ReleaseOut"]>>(`/software/${encodeURIComponent(id ?? "")}/releases`),
    enabled: !!id,
  });

export const useApprovalQueue = () =>
  useQuery({
    queryKey: keys.queue,
    queryFn: () => api<Page<Schemas["ReleaseOut"]>>("/releases?status=PENDING&withDimensions=true"),
  });

export const useTrustGraph = (publisherId?: string, softwareId?: string, includeDevices = true) =>
  useQuery({
    queryKey: [...keys.graph(publisherId), softwareId ?? "", includeDevices],
    queryFn: () =>
      api<Schemas["TrustGraphOut"]>(
        `/trust-graph${queryString({ publisherId, softwareId, includeDevices: includeDevices ? "true" : "false" })}`,
      ),
  });

export const useRelease = (key: string | null) =>
  useQuery({
    queryKey: keys.release(key ?? ""),
    queryFn: () => api<Schemas["ReleaseDetailOut"]>(`/releases/${key}`),
    enabled: !!key,
  });

/** Polls a relayer action until CONFIRMED or FAILED (docs/09 section 1, chain-write UX). */
export const useChainAction = (id: string | null) =>
  useQuery({
    queryKey: keys.action(id ?? ""),
    queryFn: () => api<Schemas["ChainActionOut"]>(`/chain-actions/${id}`),
    enabled: !!id,
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === "CONFIRMED" || status === "FAILED" ? false : 500;
    },
  });

/** Every chain write sends a fresh Idempotency-Key (docs/08 section 2). */
export const useDevices = () =>
  useQuery({ queryKey: keys.devices, queryFn: () => api<Page<Schemas["DeviceOut"]>>("/devices") });

export const useDevice = (id: string | undefined) =>
  useQuery({
    queryKey: keys.device(id ?? ""),
    queryFn: () => api<Schemas["DeviceDetailOut"]>(`/devices/${encodeURIComponent(id!)}`),
    enabled: !!id,
  });

export const useDeviceSoftware = (id: string | undefined, includeBaseline: boolean) =>
  useQuery({
    queryKey: [...keys.deviceSoftware(id ?? ""), includeBaseline],
    queryFn: () =>
      api<Page<Schemas["DeviceSoftwareOut"]>>(
        `/devices/${encodeURIComponent(id!)}/software${queryString({ includeBaseline: includeBaseline ? "true" : undefined })}`,
      ),
    enabled: !!id,
  });

/** API-DEV-08 is SYSTEM_ADMINISTRATOR only (docs/10): callers pass enabled=false for other roles. */
export const useHeartbeats = (id: string | undefined, enabled: boolean) =>
  useQuery({
    queryKey: keys.heartbeats(id ?? ""),
    queryFn: () => {
      const from = new Date(Date.now() - 3600_000).toISOString();
      return api<Page<Schemas["HeartbeatRecordOut"]>>(
        `/devices/${encodeURIComponent(id!)}/heartbeats${queryString({ from })}`,
      );
    },
    enabled: !!id && enabled,
  });

export function useChainWrite<TBody>(path: (vars: TBody) => string, body: (vars: TBody) => unknown) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (vars: TBody) =>
      api<Schemas["ChainActionOut"]>(path(vars), {
        method: "POST",
        body: body(vars),
        idempotencyKey: newIdempotencyKey(),
      }),
    onSettled: () => client.invalidateQueries(),
  });
}
