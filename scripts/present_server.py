"""present_server (presentation aid; docs/11): the WEB presenter. `present.bat` starts it and opens the page.

    python scripts/present_server.py [--port 5190] [--no-browser]

A local page (127.0.0.1 only) with Start / Run scene / Stop, a plain-language explanation of every scene, the live
result of every check with its evidence, the agent's own log, environment status, and background information.
Every scene runs certify_demo's certified step (scripts/_demo_steps*.py); this file adds control and display only.
Uses the Python standard library only (no new dependency; docs/14 section 3).

Safety: bound to 127.0.0.1; state-changing requests need the per-session token embedded in the page, so no other
web page can start or stop a demo. Stop is cooperative: the step in flight (a transaction) finishes, then the run
halts and the agent is stopped cleanly.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import queue
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from _common import REPO_ROOT, Report
from present_story import DASHBOARD, OVERVIEW, scene_json, story

UI = Path(__file__).resolve().parent / "present_ui"
TOKEN = secrets.token_urlsafe(24)
STATIC = {"app.js": "text/javascript", "style.css": "text/css"}


# ------------------------------------------------------------------ event hub (server-sent events)
class Hub:
    def __init__(self) -> None:
        self.history: list[dict[str, Any]] = []
        self.subscribers: list[queue.Queue[dict[str, Any]]] = []
        self.lock = threading.Lock()

    def publish(self, kind: str, **data: Any) -> None:
        event = {"id": len(self.history), "kind": kind, "at": time.time(), **data}
        with self.lock:
            self.history.append(event)
            if len(self.history) > 20_000:
                del self.history[:5_000]
            for q in self.subscribers:
                q.put(event)

    def subscribe(self) -> tuple[list[dict[str, Any]], queue.Queue[dict[str, Any]]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue()
        with self.lock:
            self.subscribers.append(q)
            return list(self.history), q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    def reset(self) -> None:
        with self.lock:
            self.history.clear()


HUB = Hub()


class LineTee(io.TextIOBase):
    """Copies what the demo steps print (reports, script output) to the page as log lines, per runner thread."""

    def __init__(self, original: Any, owner: threading.Thread) -> None:
        self.original, self.owner, self.buffer = original, owner, ""

    def write(self, text: str) -> int:
        self.original.write(text)
        if threading.current_thread() is self.owner:
            self.buffer += text
            while "\n" in self.buffer:
                line, self.buffer = self.buffer.split("\n", 1)
                if line.strip():
                    HUB.publish("log", source="demo", text=line.rstrip())
        return len(text)

    def flush(self) -> None:
        self.original.flush()


# ------------------------------------------------------------------ the runner
class Runner:
    def __init__(self) -> None:
        self.state = "idle"
        self.thread: threading.Thread | None = None
        self.go = threading.Event()
        self.stop_requested = threading.Event()
        self.agent: Any = None

    def busy(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def start(self, start: str, mode: str, delay: float, reset: bool) -> None:
        if self.busy():
            raise RuntimeError("a presentation is already running")
        if JOBS.busy():
            raise RuntimeError("a check is running: wait for it or stop it first")
        HUB.reset()
        self.go.clear()
        self.stop_requested.clear()
        self.thread = threading.Thread(
            target=self._run, args=(start, mode, delay, reset), name="presenter", daemon=True
        )
        self.thread.start()

    def request_go(self) -> None:
        self.go.set()

    def request_stop(self) -> None:
        self.stop_requested.set()
        self.go.set()
        HUB.publish(
            "state",
            state="stopping",
            text="Stopping: the step in progress finishes first (a transaction is never cut in half).",
        )

    def _set(self, state: str, text: str) -> None:
        self.state = state
        HUB.publish("state", state=state, text=text)

    def _run(self, start: str, mode: str, delay: float, reset: bool) -> None:
        tee = LineTee(sys.stdout, threading.current_thread())
        tailer: AgentLogTail | None = None
        plan = story(start)
        HUB.publish("plan", scenes=[scene_json(s) for s, _, _ in plan], mode=mode, start=start)
        results: list[bool] = []
        try:
            with contextlib.redirect_stdout(tee):
                self._prepare(start, reset)
                for index, (scene, fn, needs_agent) in enumerate(plan):
                    if self.stop_requested.is_set():
                        break
                    HUB.publish("scene", index=index, status="ready")
                    if mode == "guided":
                        self._set(
                            "waiting",
                            f"Scene {index + 1} of {len(plan)} is ready. Explain it, then press Run scene.",
                        )
                        self.go.wait()
                        self.go.clear()
                        if self.stop_requested.is_set():
                            break
                    if needs_agent and self.agent is None:
                        self._set(
                            "running",
                            "Starting the BlockOS agent on LAB-PC-01 (it watches Downloads and records audit events).",
                        )
                        from _agents import AgentProcess

                        self.agent = AgentProcess("LAB-PC-01")
                        tailer = AgentLogTail(self.agent)
                        tailer.start()
                    self._set("running", f"Running scene {index + 1}: {scene.title}")
                    HUB.publish("scene", index=index, status="running")
                    started = time.monotonic()
                    try:
                        rows = fn(self.agent) if needs_agent else fn()
                    except Exception as exc:  # shown, never hidden
                        traceback.print_exc()
                        rows = [("step raised", "FAIL", f"{type(exc).__name__}: {exc}")]
                    ok = all(r[1] != "FAIL" for r in rows)
                    results.append(ok)
                    HUB.publish("scene", index=index, status="pass" if ok else "fail", seconds=round(time.monotonic() - started, 1),
                                rows=[{"check": c, "result": r, "detail": d} for c, r, d in rows])  # fmt: skip
                    if mode == "auto" and index < len(plan) - 1:
                        self._set("running", f"Next scene in {delay:.0f} s ...")
                        self.stop_requested.wait(delay)
        except Exception as exc:
            traceback.print_exc()
            self._set("failed", f"The presentation stopped with an error: {type(exc).__name__}: {exc}")
            return
        finally:
            if tailer is not None:
                tailer.stop()
            if self.agent is not None:
                HUB.publish("log", source="demo", text="stopping the BlockOS agent ...")
                self.agent.stop()
                self.agent = None
        if self.stop_requested.is_set():
            self._set("stopped", f"Stopped. {sum(results)} of {len(results)} scenes run passed every check.")
        else:
            self._set("finished", f"Finished: {sum(results)} of {len(results)} scenes passed every check.")

    def _prepare(self, start: str, reset: bool) -> None:
        from certify_demo import START_STAGE

        if reset:
            self._set(
                "preparing",
                "Resetting to the Demo Master Dataset: fresh chain, fresh database, demo users (about a minute).",
            )
            import reset_demo

            if reset_demo.main() != 0:
                raise RuntimeError("reset_demo failed; run scripts/check_env.py")
            if START_STAGE[start] > 1:
                self._set(
                    "preparing",
                    f"Preparing the state just before the first scene (seed stage {START_STAGE[start]}).",
                )
                from seed_demo import seed

                rep = Report("seed")
                seed(START_STAGE[start], rep)
                rep.print()
        self._set("preparing", "Checking that the backend and the dashboard are running.")
        HUB.publish("log", source="demo", text=f"backend: {ensure_backend()}")
        HUB.publish("log", source="demo", text=f"dashboard: {ensure_dashboard()}")


RUNNER = Runner()


class AgentLogTail(threading.Thread):
    """Streams the running agent's own log (T2 in docs/11) to the page."""

    def __init__(self, agent: Any) -> None:
        super().__init__(name="agent-log", daemon=True)
        from _agents import data_dir

        self.path = data_dir(agent.device) / "logs" / "agent-certify.out"
        self.halt = threading.Event()

    def stop(self) -> None:
        self.halt.set()

    def run(self) -> None:
        position = 0
        while not self.halt.is_set():
            try:
                with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(position)
                    for line in fh:
                        HUB.publish("log", source="agent", text=_agent_line(line.rstrip()))
                    position = fh.tell()
            except OSError:
                pass
            self.halt.wait(0.5)


def _agent_line(line: str) -> str:
    try:
        entry = json.loads(line)
    except ValueError:
        return line
    extra = {k: v for k, v in entry.items() if k in ("code", "deviceId", "batchId", "txHash", "releaseKey")}
    extra |= {
        k: v for k, v in (entry.get("extra") or {}).items() if k in ("verdict", "installerState", "stagingId")
    }
    tail = " ".join(f"{k}={str(v)[:18]}" for k, v in extra.items())
    return f"{entry.get('level', '')[:4]} {entry.get('message', '')} {tail}".strip()


# ------------------------------------------------------------------ checks ("check everything")
VENV_PY = str(REPO_ROOT / ".venv" / "Scripts" / "python.exe")
CHECKS: list[dict[str, Any]] = [
    {
        "id": "env",
        "title": "Environment",
        "minutes": 1,
        "resets": False,
        "what": "Every service and setting the demo needs: environment variables, ports 8545 / 8000 / 5432 / 5173, "
        "database connection, chain ID 31337 and the deployed contracts.",
        "cmd": [VENV_PY, "scripts/check_env.py"],
    },
    {
        "id": "interfaces",
        "title": "Frozen interfaces",
        "minutes": 1,
        "resets": False,
        "what": "The contracts, ABIs, API and event schemas still match the frozen specification (docs/03, 08, 16, 25): "
        "nothing was changed except additively.",
        "cmd": [VENV_PY, "scripts/check_interfaces.py"],
    },
    {
        "id": "secrets",
        "title": "No secrets in the repository",
        "minutes": 1,
        "resets": False,
        "what": "No private keys, passwords, mnemonics or .env files are committed (docs/14 section 8).",
        "cmd": [VENV_PY, "scripts/check_secrets.py"],
    },
    {
        "id": "contracts",
        "title": "Smart-contract tests",
        "minutes": 1,
        "resets": False,
        "what": "The Solidity contracts' own test suite on a throwaway in-memory chain: roles, signatures, statuses, "
        "anchoring rules, custom errors.",
        "cmd": ["npx.cmd" if os.name == "nt" else "npx", "hardhat", "test"],
        "cwd": "contracts",
    },
    {
        "id": "demos",
        "title": "All seven demos (certification)",
        "minutes": 5,
        "resets": True,
        "what": "Resets the demo, then runs DEMO-1 to DEMO-7 unattended and checks every expected verdict, transaction "
        "and alert (88 checks). Resets the demo state.",
        "cmd": [VENV_PY, "scripts/certify_demo.py", "--all"],
    },
    {
        "id": "eval",
        "title": "Evaluation harness (smoke)",
        "minutes": 3,
        "resets": False,
        "what": "The six research experiments (E1 to E6) at reduced size: verification accuracy, anchoring cost, tamper "
        "detection, agent load, storage, ingest. Proves the measuring tools work.",
        "cmd": [VENV_PY, "-m", "pytest", "-q", "tests/evaluation", "-p", "no:cacheprovider"],
    },
    {
        "id": "gate",
        "title": "Full milestone gate (everything)",
        "minutes": 20,
        "resets": True,
        "what": "Lint, type checks, every Python test, contract tests and coverage, dashboard tests and browser tests, "
        "interface and secret checks, and all demos. Resets the demo state.",
        "cmd": [VENV_PY, "scripts/verify_all.py", "--demos", "all"],
    },
]


class Jobs:
    """One check at a time, never together with a presentation (they share the same chain and database)."""

    def __init__(self) -> None:
        self.proc: Any = None
        self.current: str | None = None
        self.results: dict[str, dict[str, Any]] = {}

    def busy(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def run(self, check_id: str) -> None:
        import subprocess

        check = next((c for c in CHECKS if c["id"] == check_id), None)
        if check is None:
            raise RuntimeError(f"unknown check {check_id}")
        if self.busy() or RUNNER.busy():
            raise RuntimeError("something is already running: wait for it or press Stop")
        env = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"}
        self.proc = subprocess.Popen(check["cmd"], cwd=REPO_ROOT / check.get("cwd", ""), stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, env=env, text=True, encoding="utf-8", errors="replace",
                                     creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))  # fmt: skip
        self.current = check_id
        started = time.monotonic()
        self.results[check_id] = {"status": "running", "startedAt": time.time()}
        HUB.publish("check", id=check_id, status="running")
        threading.Thread(target=self._pump, args=(check_id, self.proc, started), daemon=True).start()

    def _pump(self, check_id: str, proc: Any, started: float) -> None:
        for line in proc.stdout:
            if line.strip():
                HUB.publish("check-log", id=check_id, text=line.rstrip())
        code = proc.wait()
        status = "stopped" if self.results[check_id].get("stopping") else ("pass" if code == 0 else "fail")
        self.results[check_id] = {"status": status, "exitCode": code, "seconds": round(time.monotonic() - started, 1),
                                  "finishedAt": time.time()}  # fmt: skip
        HUB.publish("check", id=check_id, **self.results[check_id])
        self.current = None

    def stop(self) -> None:
        import psutil

        if not self.busy():
            return
        self.results[self.current or ""]["stopping"] = True
        try:
            parent = psutil.Process(self.proc.pid)
            for child in [*parent.children(recursive=True), parent]:
                child.kill()
        except psutil.NoSuchProcess:
            pass


JOBS = Jobs()
_CHAIN: Any = None


def chain_view() -> Any:
    """The live chain reader (re-created when the deployment changes, e.g. after a demo reset)."""
    global _CHAIN
    from present_chain import DEPLOYMENTS, ChainView

    stamp = DEPLOYMENTS.stat().st_mtime
    if _CHAIN is None or _CHAIN[0] != stamp:
        _CHAIN = (stamp, ChainView())
    return _CHAIN[1]


# ------------------------------------------------------------------ environment status
def _port(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _http_ok(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=1.5) as resp:  # noqa: S310 (fixed local URL)
            return int(resp.status) == 200
    except (OSError, ValueError):
        return False


def status() -> dict[str, Any]:
    chain = False
    try:
        req = urllib.request.Request("http://127.0.0.1:8545", data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}',
                                     headers={"Content-Type": "application/json"})  # fmt: skip
        with urllib.request.urlopen(req, timeout=1.5) as resp:  # noqa: S310 (fixed local URL)
            chain = json.loads(resp.read()).get("result") == hex(31337)
    except (OSError, ValueError):
        pass
    return {
        "chain": chain,
        "backend": _http_ok("http://127.0.0.1:8000/api/v1/health"),
        "dashboard": _port(5173),
        "agent": RUNNER.agent is not None,
        "state": RUNNER.state,
        "busy": RUNNER.busy(),
        "check": JOBS.current if JOBS.busy() else None,
    }


_DETACHED = (
    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    | getattr(subprocess, "DETACHED_PROCESS", 0)
    | getattr(subprocess, "CREATE_NO_WINDOW", 0)
)  # like scripts/_backend.py


def ensure_backend() -> str:
    """Every scene calls the backend API, so a run without a reset needs it up too (reset_demo starts it itself)."""
    import _backend
    from _common import load_env

    data_dir = Path(load_env().get("BLOCKOS_DATA_DIR", r"C:\ProgramData\BlockOS"))
    return str(_backend.start(data_dir))  # "already running", "started (pid N)", or raises with the log path


def ensure_dashboard() -> str:
    if _port(5173):
        return "already running"
    import subprocess

    npm = "npm.cmd" if os.name == "nt" else "npm"
    subprocess.Popen(
        [npm, "run", "dev"],
        cwd=REPO_ROOT / "dashboard",
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        creationflags=_DETACHED,
    )  # fmt: skip  (keeps running when the presenter closes)
    for _ in range(60):
        if _port(5173):
            return "started"
        time.sleep(1)
    return "did not start: run `npm run dev` in dashboard/"


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "BlockOSPresenter/1"

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet console
        return

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: Any, code: int = 200) -> None:
        self._send(code, json.dumps(data).encode(), "application/json")

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            html = (UI / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN)
            self._send(200, html.encode(), "text/html; charset=utf-8")
        elif path.startswith("/static/") and path[8:] in STATIC:
            self._send(200, (UI / path[8:]).read_bytes(), STATIC[path[8:]] + "; charset=utf-8")
        elif path == "/api/story":
            self._json({"scenes": [scene_json(s) for s, _, _ in story("1")], "overview": OVERVIEW,
                        "dashboard": DASHBOARD})  # fmt: skip
        elif path == "/api/status":
            self._json(status())
        elif path == "/api/events":
            self._events()
        elif path == "/api/checks":
            self._json({"checks": [{k: v for k, v in c.items() if k != "cmd"} for c in CHECKS], "results": JOBS.results,
                        "current": JOBS.current if JOBS.busy() else None})  # fmt: skip
        elif path.startswith("/api/chain/"):
            self._chain(path.removeprefix("/api/chain/"))
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        if self.headers.get("X-Presenter-Token") != TOKEN:
            self._json({"error": "missing or wrong presenter token"}, 403)
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        try:
            if self.path == "/api/start":
                RUNNER.start(str(body.get("from", "1")).upper(), body.get("mode", "guided"),
                             float(body.get("delay", 8)), bool(body.get("reset", True)))  # fmt: skip
            elif self.path == "/api/go":
                RUNNER.request_go()
            elif self.path == "/api/stop":
                RUNNER.request_stop()
            elif self.path == "/api/checks/run":
                JOBS.run(str(body.get("id", "")))
            elif self.path == "/api/checks/stop":
                JOBS.stop()
            else:
                self._json({"error": "unknown action"}, 404)
                return
        except RuntimeError as exc:
            self._json({"error": str(exc)}, 409)
            return
        self._json({"ok": True, "state": RUNNER.state})

    def _chain(self, what: str) -> None:
        from present_chain import explain

        try:
            if what == "explain":
                self._json(explain())
                return
            view = chain_view()
            data = {"summary": view.summary, "contracts": view.contracts, "registry": view.registry,
                    "blocks": lambda: view.blocks(15)}.get(what)  # fmt: skip
            if data is None:
                self._json({"error": "unknown"}, 404)
                return
            self._json(data())
        except Exception as exc:  # the chain may be down or restarting: say so, do not crash the page
            self._json(
                {
                    "error": f"blockchain not reachable or not deployed ({type(exc).__name__}: {str(exc)[:160]})"
                },
                503,
            )

    def _events(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        history, q = HUB.subscribe()
        try:
            for event in history:
                self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
            self.wfile.flush()
            while True:
                try:
                    event = q.get(timeout=15)
                    self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
                except queue.Empty:
                    self.wfile.write(b": keep-alive\n\n")
                self.wfile.flush()
        except (ConnectionError, OSError):
            pass
        finally:
            HUB.unsubscribe(q)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=5190)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    port = args.port if not _port(args.port) else 0
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"BlockOS presenter: {url}  (close this window or press Ctrl+C to quit)", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        if RUNNER.busy():
            RUNNER.request_stop()
            RUNNER.thread.join(timeout=120)  # type: ignore[union-attr]
    return 0


if __name__ == "__main__":
    sys.exit(main())
