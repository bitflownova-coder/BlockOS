"""State-preserving chain pause for failure tests (docs/17 FAIL-03).

The Hardhat node keeps its state in memory, so stopping it would lose the chain. Instead, components under test
point at this TCP proxy (127.0.0.1:8546 -> 127.0.0.1:8545). `pause` closes the listening socket and drops every
open connection (clients see a real "connection refused"); `resume` listens again. Chain state is untouched.

    python scripts/rpc_proxy.py serve [--listen 8546] [--target 8545]   (foreground; used by chain_ctl start)
    python scripts/rpc_proxy.py pause | resume | status                  (control through a small state file)
"""

from __future__ import annotations

import argparse
import os
import select
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

STATE_FILE = Path(os.environ.get("BLOCKOS_DATA_DIR", tempfile.gettempdir())) / "rpc_proxy.state"


class RpcProxy:
    def __init__(self, listen_port: int = 8546, target_port: int = 8545, host: str = "127.0.0.1") -> None:
        self.host = host
        self.listen_port = listen_port
        self.target = (host, target_port)
        self._server: socket.socket | None = None
        self._conns: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.paused = False

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.listen_port}"

    def start(self) -> RpcProxy:
        self._listen()
        return self

    def _listen(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.listen_port))
        server.listen(64)
        self._server = server
        threading.Thread(target=self._accept_loop, args=(server,), daemon=True, name="rpc-proxy").start()

    def _accept_loop(self, server: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                client, _ = server.accept()
            except OSError:
                return  # listener closed (pause/stop)
            try:
                upstream = socket.create_connection(self.target, timeout=5)
            except OSError:
                client.close()
                continue
            with self._lock:
                self._conns.update((client, upstream))
            threading.Thread(target=self._pipe, args=(client, upstream), daemon=True).start()

    def _pipe(self, a: socket.socket, b: socket.socket) -> None:
        try:
            while True:
                ready, _, _ = select.select([a, b], [], [], 1.0)
                if self._stop.is_set():
                    return
                for src in ready:
                    data = src.recv(65536)
                    if not data:
                        return
                    (b if src is a else a).sendall(data)
        except OSError:
            return
        finally:
            for s in (a, b):
                with self._lock:
                    self._conns.discard(s)
                try:
                    s.close()
                except OSError:
                    pass

    def _drop_all(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for s in conns:
            try:
                s.shutdown(socket.SHUT_RDWR)
                s.close()
            except OSError:
                pass

    def pause(self) -> None:
        if not self.paused:
            self._drop_all()
            self.paused = True

    def resume(self) -> None:
        if self.paused:
            self._listen()
            self.paused = False

    def stop(self) -> None:
        self._stop.set()
        self._drop_all()


def serve(listen: int, target: int) -> int:
    proxy = RpcProxy(listen, target).start()
    STATE_FILE.write_text("running", encoding="utf-8")
    print(f"rpc proxy {proxy.url} -> 127.0.0.1:{target} (state file {STATE_FILE})", flush=True)
    try:
        while True:
            wanted = STATE_FILE.read_text(encoding="utf-8").strip() if STATE_FILE.exists() else "running"
            if wanted == "paused" and not proxy.paused:
                proxy.pause()
                print("paused", flush=True)
            elif wanted == "running" and proxy.paused:
                proxy.resume()
                print("resumed", flush=True)
            time.sleep(0.2)
    except KeyboardInterrupt:
        proxy.stop()
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["serve", "pause", "resume", "status"])
    parser.add_argument("--listen", type=int, default=8546)
    parser.add_argument("--target", type=int, default=8545)
    args = parser.parse_args()
    if args.command == "serve":
        return serve(args.listen, args.target)
    if args.command in ("pause", "resume"):
        STATE_FILE.write_text("paused" if args.command == "pause" else "running", encoding="utf-8")
    print(STATE_FILE.read_text(encoding="utf-8").strip() if STATE_FILE.exists() else "not running")
    return 0


if __name__ == "__main__":
    sys.exit(main())
