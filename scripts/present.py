"""present (presentation aid; docs/11): the TERMINAL presenter. The web presenter is present_server.py
(present.bat opens it; `present.bat --terminal` runs this one). Walks an audience through the demo story, live.

    scripts/present.bat                      full story (double-click; same options as below)
    python scripts/present.py                 full story (resets the demo first, about 25 minutes)
    python scripts/present.py --from 6        start at DEMO-6 (the earlier stages are seeded silently)
    python scripts/present.py --auto 8        no key presses: pause 8 s between scenes
    python scripts/present.py --no-browser    do not open dashboard screens

Each scene says in plain words what is about to happen and why it matters, waits for Enter, runs the SAME steps
that certify_demo certifies (scripts/_demo_steps*.py: real CLI, real chain, real agent, real API), shows every check
with its evidence, then opens the dashboard screen to look at. It adds narration only: no demo behaviour, verdict or
data is defined here.

Launch: double-click scripts/present.bat (or run it with the options above).

Before presenting: the dashboard should be signed in as `secadmin` (scenes 7 use `investigator`); the demo passwords
are in demo/dataset.yaml.
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import textwrap
import time
import webbrowser

from _common import REPO_ROOT, Report
from present_story import DASHBOARD, story

WIDTH = 96


# ------------------------------------------------------------------ terminal presentation
def _vt() -> None:
    if os.name == "nt":
        os.system("")  # noqa: S605  enables ANSI colours in the Windows console
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(encoding="utf-8", errors="replace")


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m"


def banner(title: str) -> None:
    print("\n" + c("=" * WIDTH, "36"))
    print(c(f"  {title}", "1;36"))
    print(c("=" * WIDTH, "36"))


def para(label: str, text: str, colour: str = "0") -> None:
    lines = textwrap.wrap(text, WIDTH - 12)
    print(c(f"  {label:<9}", "1;33") + c(lines[0], colour))
    for line in lines[1:]:
        print(" " * 11 + c(line, colour))


def pause(auto: float | None, prompt: str) -> None:
    if auto is not None:
        time.sleep(auto)
        return
    input(c(f"\n  >> {prompt} [Enter] ", "1;35"))


def show_rows(rows: list[tuple[str, str, str]]) -> bool:
    ok = True
    for check, result, detail in rows:
        mark = {"PASS": c("  ✓", "1;32"), "FAIL": c("  ✗", "1;31")}.get(result, c("  •", "33"))
        ok = ok and result != "FAIL"
        print(f"{mark} {check}" + (c(f"   {detail[: WIDTH - len(check) - 8]}", "90") if detail else ""))
    return ok


def dashboard_up() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 5173), timeout=1):
            return True
    except OSError:
        return False


_DETACHED = (
    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    | getattr(subprocess, "DETACHED_PROCESS", 0)
    | getattr(subprocess, "CREATE_NO_WINDOW", 0)
)  # like scripts/_backend.py


def ensure_dashboard() -> str:
    if dashboard_up():
        return "already running"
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
        if dashboard_up():
            return "started"
        time.sleep(1)
    return "did not start (open it with: cd dashboard && npm run dev)"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--from", dest="start", default="1", help="first demo: 1, 2A, 2B, 3 ... 7B")
    parser.add_argument("--auto", type=float, help="seconds between scenes instead of key presses")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument(
        "--no-reset", action="store_true", help="continue from the current state (rehearsal only)"
    )
    args = parser.parse_args()
    _vt()
    from certify_demo import DEMOS, START_STAGE

    start = args.start.upper()
    if start not in DEMOS:
        parser.error(f"--from must be one of {', '.join(DEMOS)}")
    banner("BlockOS — a blockchain-backed chain of trust")
    para("Thesis", "BlockOS establishes a blockchain-backed chain of trust from publisher -> signing key -> software "
                   "-> release -> update -> endpoint installation -> subsequent forensic audit evidence.")  # fmt: skip
    para("Setting", "One Hardhat chain (31337), the BlockOS backend and dashboard, and the agent on LAB-PC-01. Every "
                    "step below is real: real signatures, real transactions, real verdicts read from the chain.")  # fmt: skip
    pause(args.auto, "Prepare the demo environment")
    rep = Report("present (preparation)")
    if not args.no_reset:
        import reset_demo

        print(c("  resetting to the Demo Master Dataset (about 1 minute) ...", "90"))
        code = reset_demo.main()
        if code != 0:
            print(c("  reset_demo failed: fix the environment and try again (scripts/check_env.py)", "1;31"))
            return 1
        if START_STAGE[start] > 1:
            from seed_demo import seed

            seed(START_STAGE[start], rep)
    print(c(f"  dashboard: {ensure_dashboard()} at {DASHBOARD}", "90"))
    if not args.no_browser:
        webbrowser.open(DASHBOARD)
    agent = None
    results: list[bool] = []
    try:
        for n, (scene, fn, needs_agent) in enumerate(story(start), start=1):
            banner(f"Scene {n}.  {scene.title}")
            para("What", scene.say)
            para("Why", scene.why)
            pause(args.auto, "Run it")
            if needs_agent and agent is None:
                from _agents import AgentProcess

                print(c("  starting the BlockOS agent on LAB-PC-01 ...", "90"))
                agent = AgentProcess("LAB-PC-01")
            started = time.monotonic()
            try:
                rows = fn(agent) if needs_agent else fn()
            except Exception as exc:  # shown, never hidden
                rows = [("step raised", "FAIL", f"{type(exc).__name__}: {exc}")]
            print(c(f"\n  Result ({time.monotonic() - started:.0f} s):", "1"))
            results.append(show_rows(rows))
            print()
            para("Look at", scene.watch, "32")
            if not args.no_browser:
                webbrowser.open(DASHBOARD + scene.screen)
            pause(args.auto, "Next scene")
    except KeyboardInterrupt:
        print(c("\n  presentation stopped.", "33"))
    finally:
        if agent is not None:
            agent.stop()
    banner("Summary")
    para("Scenes", f"{sum(results)} of {len(results)} ran with every check passing.")
    para("Chain", "publisher -> key -> software -> release -> update -> installation -> anchored audit evidence: each "
                  "link was checked against the chain, and each attack above was detected at its link.")  # fmt: skip
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
