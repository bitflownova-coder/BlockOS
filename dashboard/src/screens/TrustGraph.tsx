// SCR-06 Software Trust Graph — M2 skeleton: publisher -> keys -> software -> releases (devices join in M3).
// Layered top-to-bottom layout with dagre (docs/09 SCR-06); node detail links chain references.
import dagre from "dagre";
import { useMemo, useState } from "react";
import { Background, Controls, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { Schemas } from "../api/client";
import { useTrustGraph } from "../api/hooks";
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
  }));
  return { nodes, edges };
}

export function TrustGraph() {
  const graph = useTrustGraph();
  const [selected, setSelected] = useState<string | null>(null);
  const flow = useMemo(() => (graph.data ? layout(graph.data) : null), [graph.data]);
  if (graph.isPending) return <Skeleton rows={8} />;
  if (graph.isError) return <ErrorCard error={graph.error} onRetry={() => void graph.refetch()} />;
  if (!graph.data.nodes.length) return <Empty>No publishers registered yet.</Empty>;
  const node = graph.data.nodes.find((n) => n.id === selected);
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Software Trust Graph</h1>
      <div className="h-[520px] rounded border bg-white" data-testid="trust-graph">
        <ReactFlow nodes={flow!.nodes} edges={flow!.edges} fitView onNodeClick={(_, n) => setSelected(n.id)}>
          <Background />
          <Controls />
        </ReactFlow>
      </div>
      {node && (
        <Card title="Node detail">
          <div className="space-y-1 text-sm">
            <div>
              {node.type} · {node.label} {node.status && <StatusBadge value={node.status} />}
            </div>
            {Object.entries(node.data).map(([k, v]) => (
              <div key={k} className="text-xs">
                <span className="text-slate-500">{k}</span>{" "}
                {typeof v === "string" && v.startsWith("0x") ? (
                  <HashText value={v} address={v.length === 42} />
                ) : (
                  String(v ?? "—")
                )}
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
