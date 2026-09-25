// WebSocket client (docs/08 section 7): subscribe, reconnect with backoff, refetch via REST after reconnect.
import type { QueryClient } from "@tanstack/react-query";

export type ChainPill = {
  status: "ONLINE" | "LAGGING" | "OFFLINE";
  latestBlock: number | null;
  indexedBlock: number | null;
};

export function connectWs(
  token: string,
  client: QueryClient,
  onChain: (indexed: number) => void,
): () => void {
  let socket: WebSocket | null = null;
  let closed = false;
  let delay = 1000;

  const open = () => {
    const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws?token=${encodeURIComponent(token)}`;
    socket = new WebSocket(url);
    socket.onopen = () => {
      delay = 1000;
      socket?.send(
        JSON.stringify({
          action: "subscribe",
          channels: ["chain", "chain-actions", "alerts", "verifications", "devices"],
        }),
      );
      client.invalidateQueries();
    };
    socket.onmessage = (event) => {
      const message = JSON.parse(String(event.data)) as {
        channel?: string;
        type?: string;
        data?: Record<string, unknown>;
      };
      if (message.type === "chain.indexed") {
        onChain(Number(message.data?.indexedBlock ?? 0));
        client.invalidateQueries();
      } else if (message.channel === "chain-actions" && message.data?.id) {
        client.invalidateQueries({ queryKey: ["chain-action", String(message.data.id)] });
      } else if (message.channel === "alerts") {
        client.invalidateQueries({ queryKey: ["alerts"] });
        client.invalidateQueries({ queryKey: ["alert"] });
        client.invalidateQueries({ queryKey: ["summary"] });
      } else if (message.channel === "verifications") {
        client.invalidateQueries({ queryKey: ["verifications"] });
        client.invalidateQueries({ queryKey: ["summary"] });
      } else if (message.channel === "devices") {
        client.invalidateQueries({ queryKey: ["enrolments"] });
        client.invalidateQueries({ queryKey: ["devices"] });
        client.invalidateQueries({ queryKey: ["device"] });
        client.invalidateQueries({ queryKey: ["device-heartbeats"] });
      }
    };
    socket.onclose = () => {
      if (closed) return;
      setTimeout(open, delay);
      delay = Math.min(delay * 2, 30_000);
    };
  };
  open();
  return () => {
    closed = true;
    socket?.close();
  };
}
