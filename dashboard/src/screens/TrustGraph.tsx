// SCR-06 Software Trust Graph (docs/09 SCR-06): publisher -> keys -> software -> releases -> devices.
// Layered top-to-bottom layout with dagre (docs/09 SCR-06); node detail links chain references.
import dagre from "dagre";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import {
  Background,
  Controls,
  getViewportForBounds,
  ReactFlow,
  type Edge,
  type Node,
  type ReactFlowInstance,
} from "@xyflow/react";
import { toPng } from "html-to-image";
import "@xyflow/react/dist/style.css";
import type { Schemas } from "../api/client";
import { usePublishers, useRelease, useSoftwareList, useTrustGraph } from "../api/hooks";
import { DimensionStrip } from "../components/DimensionStrip";
import { useChainOffline } from "../components/Layout";
import { Card, Empty, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";
import { badgeFor, toneClass } from "../domain/badges";
import { displayAddress, shortHash } from "../domain/format";

const RANK: Record<string, number> = { publisher: 0, key: 1, software: 2, release: 3, device: 4 };

export function layout(graph: Schemas["TrustGraphOut"]): { nodes: Node[]; edges: Edge[] } {
  const g = new dagre.graphlib.Graph();
  g.setGraph({ rankdir: "TB", nodesep: 40, ranksep: 70 });
  g.setDefaultEdgeLabel(() => ({}));
  for (const n of graph.nodes) g.setNode(n.id, { width: 190, height: 56, rank: RANK[n.type] });
  for (const e of graph.edges) if (e.type !== "previous") g.setEdge(e.source, e.target);
  dagre.layout(g);
  const nodes: Node[] = graph.nodes.map((n) => {
    const pos = g.node(n.id);
    const badge = badgeFor(n.status);
    const label = n.type === "key" ? shortHash(displayAddress(n.label)) : n.label;
    return {
      id: n.id,
      position: { x: (pos?.x ?? 0) - 95, y: (pos?.y ?? 0) - 28 },
      data: {
        label: `${n.type.toUpperCase()} · ${label}${n.status ? `\n${badge.icon} ${badge.label}` : ""}`,
      },
      className: `whitespace-pre-line rounded border-2 text-xs ${n.status ? toneClass[badge.tone] : "bg-white"} ${
        n.status === "REVOKED" ? "line-through opacity-60" : ""
      }`,
    };
  });
  const edges: Edge[] = graph.edges.map((e, i) => ({
    id: `${e.source}->${e.target}-${i}`,
    source: e.source,
    target: e.target,
    animated: false,
    style:
      e.type === "signed" && e.current === false
        ? { strokeDasharray: "6 4" }
        : e.type === "previous"
          ? { stroke: "#94a3b8" }
          : undefined,
    label: e.type === "signed" ? (e.current === false ? "signed (historical)" : "signed") : undefined,
    data: {
      meaning:
        e.type === "signed"
          ? `signed by this key${e.current === false ? " (historical)" : " (current signer)"}`
          : (EDGE_MEANING[e.type] ?? e.type),
    },
  }));
  return { nodes, edges };
}

const EDGE_MEANING: Record<string, string> = {
  "owns-key": "publisher owns this signing key",
  "owns-software": "publisher owns this software",
  "has-release": "release of this software",
  previous: "previous release (previousReleaseKey)",
  "installed-on": "installed TRUSTED on this device",
};

const PNG_WIDTH = 1600;
const PNG_HEIGHT = 1000;

/** Export PNG (ADR-002): the React Flow approach — fit every node into a fixed-size image of the viewport. */
async function exportPng(instance: ReactFlowInstance, box: HTMLDivElement | null): Promise<void> {
  const viewport = box?.querySelector<HTMLElement>(".react-flow__viewport");
  if (!viewport) return;
  const bounds = instance.getNodesBounds(instance.getNodes());
  const vp = getViewportForBounds(bounds, PNG_WIDTH, PNG_HEIGHT, 0.2, 2, 0.1);
  const url = await toPng(viewport, {
    backgroundColor: "#ffffff",
    width: PNG_WIDTH,
    height: PNG_HEIGHT,
    style: {
      width: `${PNG_WIDTH}px`,
      height: `${PNG_HEIGHT}px`,
      transform: `translate(${vp.x}px, ${vp.y}px) scale(${vp.zoom})`,
    },
  });
  const a = document.createElement("a");
  a.href = url;
  a.download = `blockos-trust-graph-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.png`;
  a.click();
}

export function TrustGraph() {
  const [publisherId, setPublisherId] = useState("");
  const [softwareId, setSoftwareId] = useState("");
  const [devices, setDevices] = useState(true);
  const graph = useTrustGraph(publisherId || undefined, softwareId || undefined, devices);
  const publishers = usePublishers();
  const software = useSoftwareList();
  const offline = useChainOffline();
  const [selected, setSelected] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [instance, setInstance] = useState<ReactFlowInstance | null>(null);
  const [pulsing, setPulsing] = useState<Set<string>>(new Set());
  const previous = useRef<Map<string, string | null>>(new Map());
  const graphBox = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // live updates: nodes whose status changed since the last refetch pulse for 2 s (docs/09 SCR-06)
    if (!graph.data) return;
    const changed = new Set<string>();
    for (const n of graph.data.nodes) {
      if (previous.current.has(n.id) && previous.current.get(n.id) !== n.status) changed.add(n.id);
      previous.current.set(n.id, n.status);
    }
    if (changed.size === 0) return;
    const start = setTimeout(() => setPulsing(changed), 0);
    const stop = setTimeout(() => setPulsing(new Set()), 2000);
    return () => {
      clearTimeout(start);
      clearTimeout(stop);
    };
  }, [graph.data]);
  const flow = useMemo(() => {
    if (!graph.data) return null;
    const f = layout(graph.data);
    return {
      ...f,
      nodes: f.nodes.map((n) =>
        pulsing.has(n.id)
          ? { ...n, className: `${n.className ?? ""} animate-pulse ring-4 ring-blue-400` }
          : n,
      ),
    };
  }, [graph.data, pulsing]);
  if (graph.isPending) return <Skeleton rows={8} />;
  if (graph.isError) return <ErrorCard error={graph.error} onRetry={() => void graph.refetch()} />;
  if (!graph.data.nodes.length && !publisherId && !softwareId)
    return <Empty>No publishers registered yet.</Empty>;
  const node = graph.data.nodes.find((n) => n.id === selected);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold">Software Trust Graph</h1>
        <select
          aria-label="Publisher filter"
          className="rounded border px-2 py-1 text-sm"
          value={publisherId}
          onChange={(e) => setPublisherId(e.target.value)}
        >
          <option value="">All publishers</option>
          {(publishers.data?.items ?? []).map((p) => (
            <option key={p.publisherId} value={p.publisherId}>
              {p.publisherId} {p.name}
            </option>
          ))}
        </select>
        <select
          aria-label="Software filter"
          className="rounded border px-2 py-1 text-sm"
          value={softwareId}
          onChange={(e) => setSoftwareId(e.target.value)}
        >
          <option value="">All software</option>
          {(software.data?.items ?? []).map((sw) => (
            <option key={sw.softwareId} value={sw.softwareId}>
              {sw.softwareId} {sw.name}
            </option>
          ))}
        </select>
        <label className="text-sm">
          <input
            type="checkbox"
            className="mr-1"
            checked={devices}
            onChange={(e) => setDevices(e.target.checked)}
          />
          devices
        </label>
        <button
          type="button"
          className="rounded border px-3 py-1 text-sm"
          onClick={() => void instance?.fitView()}
        >
          Fit
        </button>
        <button
          type="button"
          className="rounded border px-3 py-1 text-sm"
          disabled={!instance}
          onClick={() => instance && void exportPng(instance, graphBox.current)}
        >
          Export PNG
        </button>
      </div>
      <div className="relative h-[520px] rounded border bg-white" data-testid="trust-graph" ref={graphBox}>
        {offline && (
          <span
            className="pointer-events-none absolute right-3 top-2 z-10 text-sm font-semibold text-amber-700"
            data-testid="stale"
          >
            ⚠ stale
          </span>
        )}
        <ReactFlow
          nodes={flow!.nodes}
          edges={flow!.edges}
          fitView
          onInit={setInstance}
          onNodeClick={(_, n) => setSelected(n.id)}
          onEdgeMouseEnter={(_, e) => setHover(`${e.source} → ${e.target}: ${String(e.data?.meaning ?? "")}`)}
          onEdgeMouseLeave={() => setHover(null)}
        >
          <Background />
          <Controls />
        </ReactFlow>
      </div>
      <p className="h-4 text-xs text-slate-600" data-testid="edge-hover">
        {hover ?? ""}
      </p>
      {node && <NodeDetail node={node} offline={offline} />}
    </div>
  );
}

function NodeDetail({ node, offline }: { node: Schemas["GraphNodeOut"]; offline: boolean }) {
  const releaseKey = node.type === "release" ? node.id.slice("release:".length) : null;
  const release = useRelease(releaseKey);
  return (
    <Card title="Node detail">
      <div className="space-y-1 text-sm" data-testid="node-detail">
        <div>
          {node.type} · {node.label} {node.status && <StatusBadge value={node.status} />}
          {releaseKey && (
            <Link className="ml-2 text-blue-700 underline" to={`/releases/${releaseKey}`}>
              release detail →
            </Link>
          )}
        </div>
        {releaseKey &&
          (offline || !release.data?.dimensions ? (
            <div className="text-xs">verdict ⧗ UNAVAILABLE</div>
          ) : (
            <DimensionStrip dimensions={release.data.dimensions} />
          ))}
        {Object.entries(node.data).map(([k, v]) => (
          <div key={k} className="text-xs">
            <span className="text-slate-500">{k}</span>{" "}
            {typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v) && k.toLowerCase().includes("tx") ? (
              <Link className="text-blue-700 underline" to={`/explorer/tx/${v}`}>
                <HashText value={v} />
              </Link>
            ) : typeof v === "string" && v.startsWith("0x") ? (
              <HashText value={v} address={v.length === 42} />
            ) : typeof v === "number" && k.toLowerCase().includes("block") ? (
              <Link className="text-blue-700 underline" to={`/explorer/block/${v}`}>
                {v}
              </Link>
            ) : (
              String(typeof v === "object" ? JSON.stringify(v) : (v ?? "—"))
            )}
          </div>
        ))}
      </div>
    </Card>
  );
}
