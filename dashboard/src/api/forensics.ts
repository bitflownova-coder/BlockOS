// M6 data hooks (docs/09 section 6): investigations, forensic runs, reports, audit events, explorer, users.
import { useQuery } from "@tanstack/react-query";
import { api, type Schemas } from "./client";
import { queryString } from "./hooks";

type Page<T> = { items: T[]; nextCursor: string | null };

export type Investigation = Schemas["InvestigationOut"];
export type InvestigationDetail = Schemas["InvestigationDetailOut"];
export type RunDetail = Schemas["ForensicRunDetailOut"];
export type Report = Schemas["ReportOut"];
export type AuditEvent = Schemas["AuditEventOut"];
export type AuditBatch = Schemas["AuditBatchOut"];

export const forensicKeys = {
  investigations: (status: string) => ["investigations", status] as const,
  investigation: (id: string) => ["investigation", id] as const,
  run: (id: string, status: string) => ["forensic-run", id, status] as const,
  reports: (investigationId: string) => ["reports", investigationId] as const,
  auditEvents: (query: string) => ["audit-events", query] as const,
  auditBatches: (query: string) => ["audit-batches", query] as const,
  blocks: (from: string) => ["explorer-blocks", from] as const,
  block: (n: string) => ["explorer-block", n] as const,
  tx: (hash: string) => ["explorer-tx", hash] as const,
  chainEvents: (query: string) => ["explorer-events", query] as const,
  users: ["users"] as const,
};

export const useInvestigations = (status: string) =>
  useQuery({
    queryKey: forensicKeys.investigations(status),
    queryFn: () => api<Page<Investigation>>(`/investigations${queryString({ status })}`),
  });

export const useInvestigation = (id: string | undefined) =>
  useQuery({
    queryKey: forensicKeys.investigation(id ?? ""),
    queryFn: () => api<InvestigationDetail>(`/investigations/${id}`),
    enabled: !!id,
  });

/** A forensic run; polls every second until it completes (the WS `investigations` channel also invalidates). */
export const useRun = (id: string | undefined, status = "") =>
  useQuery({
    queryKey: forensicKeys.run(id ?? "", status),
    queryFn: () => api<RunDetail>(`/forensic-runs/${id}${queryString({ status, limit: "200" })}`),
    enabled: !!id,
    refetchInterval: (query) => (query.state.data && !query.state.data.run.completedAt ? 1000 : false),
  });

export const useReports = (investigationId = "") =>
  useQuery({
    queryKey: forensicKeys.reports(investigationId),
    queryFn: () => api<Page<Report>>(`/reports${queryString({ investigationId, limit: "200" })}`),
  });

export const useAuditEvents = (filters: Record<string, string | undefined>) =>
  useQuery({
    queryKey: forensicKeys.auditEvents(queryString(filters)),
    queryFn: () => api<Page<AuditEvent>>(`/audit/events${queryString({ ...filters, limit: "200" })}`),
    enabled: !!filters.deviceId,
  });

export const useAuditBatches = (filters: Record<string, string | undefined>) =>
  useQuery({
    queryKey: forensicKeys.auditBatches(queryString(filters)),
    queryFn: () => api<Page<AuditBatch>>(`/audit/batches${queryString({ ...filters, limit: "200" })}`),
    enabled: !!filters.deviceId,
  });

// Explorer (API-EXP-01…04): responses are decoded chain data
export interface BlockRow {
  number: number;
  hash: string;
  parentHash: string;
  timestamp: number;
  txCount: number;
  blockosTxCount: number;
}
export interface TxRow {
  hash: string;
  from: string;
  to: string | null;
  contract: string | null;
  function: string | null;
  decodedArgs: Record<string, unknown> | null;
  status: number;
}
export interface TxDetail {
  tx: {
    hash: string;
    from: string;
    to: string | null;
    nonce: number;
    value: string;
    blockNumber: number;
    input: string;
  };
  receipt: { status: number; gasUsed: number; blockNumber: number; logCount: number };
  decodedCall: { contract: string; function: string | null; args: Record<string, unknown> | null } | null;
  decodedEvents: { contract: string; event: string; logIndex: number; args: Record<string, unknown> }[];
  decodedError: { error: string | null; code: string; args?: Record<string, unknown> } | null;
}

export const useBlocks = (fromBlock?: string) =>
  useQuery({
    queryKey: forensicKeys.blocks(fromBlock ?? "latest"),
    queryFn: () =>
      api<{ items: BlockRow[]; latestBlock: number }>(
        `/explorer/blocks${queryString({ fromBlock, limit: "20" })}`,
      ),
  });

export const useBlock = (n: string | undefined) =>
  useQuery({
    queryKey: forensicKeys.block(n ?? ""),
    queryFn: () => api<{ block: BlockRow; transactions: TxRow[] }>(`/explorer/blocks/${n}`),
    enabled: !!n,
  });

export const useTx = (hash: string | undefined) =>
  useQuery({
    queryKey: forensicKeys.tx(hash ?? ""),
    queryFn: () => api<TxDetail>(`/explorer/tx/${hash}`),
    enabled: !!hash,
  });

export const useUsers = () =>
  useQuery({ queryKey: forensicKeys.users, queryFn: () => api<Page<Schemas["UserRecordOut"]>>("/users") });
