"""Command line: `blockos-agent enroll|run|status` and `blockos install` (docs/06 section 3)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from blockos_core import canonical
from blockos_core.errors import BlockOSError
from blockos_core.logging import configure_logging

from .api import AgentApi
from .chain import AgentChain
from .config import AgentConfig, load_config
from .enroll import enroll
from .gatekeeper import Gatekeeper
from .identity import load_identity
from .install import EXIT_USAGE, Installer
from .runner import AgentRunner, running_pid
from .spool import Spool

STATE_LABELS = {
    "DETECTED": "Detected", "STAGING": "Staging", "VERIFYING": "Verifying",
    "TRUSTED": "TRUSTED - run `blockos install`", "HELD": "HELD - awaiting approval / publisher suspended",
    "PENDING_CHAIN": "Verification unavailable - held (fail closed)", "QUARANTINED": "QUARANTINED",
    "INSTALLING": "Installing", "INSTALLED": "Installed", "INSTALL_FAILED": "Install failed",
}  # fmt: skip


def _config(args: argparse.Namespace) -> AgentConfig:
    cfg = load_config(Path(args.config) if args.config else None)
    if getattr(args, "device_id", None):
        cfg.device_id = args.device_id
    return cfg


def _fail(exc: BlockOSError) -> int:
    print(f"{exc.code}: {exc.message}", file=sys.stderr)
    return EXIT_USAGE


def cmd_enroll(args: argparse.Namespace) -> int:
    cfg = _config(args)
    configure_logging("agent", cfg.logs_dir)
    try:
        status = enroll(cfg, import_keystore=Path(args.import_keystore) if args.import_keystore else None,
                        wait=not args.no_wait)  # fmt: skip
    except BlockOSError as exc:
        return _fail(exc)
    return 0 if status in ("APPROVED", "PENDING_ENROLMENT") else 1


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _config(args)
    configure_logging("agent", cfg.logs_dir)
    try:
        runner = AgentRunner(cfg)
    except BlockOSError as exc:
        return _fail(exc)
    import signal

    def _stop(*_: object) -> None:  # Ctrl+C, Ctrl+Break (console group) or SIGTERM: clean AGENT_STOPPED
        runner.stop_event.set()

    for name in ("SIGINT", "SIGBREAK", "SIGTERM"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _stop)
    runner.run_forever()
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = _config(args)
    spool = Spool(cfg.spool_path)
    try:
        if args.retry_anchor:
            from .batching import retry_failed

            ok = retry_failed(spool, args.retry_anchor)
            print(
                f"batch {args.retry_anchor} {'queued for anchoring again' if ok else 'is not FAILED_ANCHOR'}"
            )
            if not ok:
                return EXIT_USAGE
        if (
            args.export_spool
        ):  # FR-105: upload {seq, eventHash} of anchored events for spool-assisted forensics
            from .spool_export import export_spool

            if args.from_seq is None or args.to_seq is None:
                print("--export-spool needs --from-seq and --to-seq")
                return EXIT_USAGE
            identity = load_identity(cfg)
            out = export_spool(
                spool, AgentApi(cfg.api_url, cfg.device_id, identity.key), args.from_seq, args.to_seq
            )
            print(
                f"spool export {out['exportId']}: seq {out['firstSeq']}-{out['lastSeq']} ({out['count']} events)"
            )
        if args.reverify:
            if running_pid(cfg) is not None:
                Gatekeeper(cfg, spool, AgentChain(cfg).reader).request_reverify()
                print("re-verification requested from the running agent")
            else:
                gk = Gatekeeper(cfg, spool, AgentChain(cfg).reader)
                for row in spool.staged_in("HELD", "PENDING_CHAIN"):
                    result = gk.verify(row.staging_id)
                    print(f"{row.staging_id} -> {result.verdict}")
        staged = spool.all_staged()
        info = {
            "deviceId": spool.get("device_id"), "epoch": int(spool.get("epoch", "0") or 0),
            "enrolment": spool.get("enrolment_status"), "lastSeq": int(spool.get("last_seq", "0") or 0),
            "agentRunning": running_pid(cfg) is not None, "outboxDepth": spool.outbox_depth(),
            "staged": [{"stagingId": s.staging_id, "fileName": s.file_name, "state": s.state, "verdict": s.verdict,
                        "path": s.staged_path} for s in staged],
        }  # fmt: skip
    finally:
        spool.close()
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    print(f"device {info['deviceId']}  epoch {info['epoch']}  enrolment {info['enrolment']}  "
          f"lastSeq {info['lastSeq']}  agent {'RUNNING' if info['agentRunning'] else 'not running'}  "
          f"outbox {info['outboxDepth']}")  # fmt: skip
    for s in staged:
        print(f"  {s.staging_id}  {s.file_name:<36} {STATE_LABELS.get(s.state, s.state)}"
              f"{'  (' + s.verdict + ')' if s.verdict and s.state == 'QUARANTINED' else ''}")  # fmt: skip
    return 0


def cmd_seal_now(args: argparse.Namespace) -> int:
    """Operator seal (FR-090). A running agent picks the request up on its next tick and anchors the batch."""
    cfg = _config(args)
    spool = Spool(cfg.spool_path)
    try:
        if running_pid(cfg) is not None:
            spool.set(seal_requested=canonical.now())
            print("seal requested from the running agent")
            return 0
        from .batching import Anchorer, Sealer

        batch = Sealer(spool).seal()
        if batch is None:
            print("no open batch (nothing to seal)")
            return 0
        print(
            f"sealed {batch['batch_id']} seq {batch['first_seq']}-{batch['last_seq']} root {batch['merkle_root']}"
        )
        identity = load_identity(cfg)
        print("anchor: " + ", ".join(Anchorer(spool, AgentChain(cfg), identity.key, cfg.device_id).tick()))
        return 0
    except BlockOSError as exc:
        return _fail(exc)
    finally:
        spool.close()


def cmd_install(args: argparse.Namespace) -> int:
    cfg = _config(args)
    configure_logging("install", cfg.logs_dir)  # docs/25 section 5.1: service "install"
    spool = Spool(cfg.spool_path)
    try:
        identity = load_identity(cfg)
        chain = AgentChain(cfg)
        installer = Installer(Gatekeeper(cfg, spool, chain.reader), chain, identity.key)
        outcome = installer.install(args.target)
    except BlockOSError as exc:
        return _fail(exc)
    finally:
        spool.close()
    print(outcome.message)
    return outcome.exit_code


def _parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog)
    parser.add_argument(
        "--config", help="explicit test override file (agent.test.toml); never used by the demo"
    )
    return parser


def agent_main(argv: list[str] | None = None) -> int:
    parser = _parser("blockos-agent")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("enroll", help="generate the device key and request enrolment")
    p.add_argument("--device-id")
    p.add_argument("--import-keystore", help="use an existing (LOCAL-TEST-ONLY fixture) keystore")
    p.add_argument("--no-wait", action="store_true")
    p.set_defaults(func=cmd_enroll)
    p = sub.add_parser("run", help="run the gatekeeper in the foreground")
    p.set_defaults(func=cmd_run)
    p = sub.add_parser("status", help="show enrolment, staged files and outbox depth")
    p.add_argument("--reverify", action="store_true")
    p.add_argument(
        "--retry-anchor", metavar="BATCH_ID", help="re-queue a FAILED_ANCHOR batch (docs/17 FAIL-06)"
    )
    p.add_argument("--json", action="store_true")
    p.add_argument(
        "--export-spool", action="store_true", help="upload anchored {seq, eventHash} pairs (FR-105)"
    )
    p.add_argument("--from-seq", type=int)
    p.add_argument("--to-seq", type=int)
    p.set_defaults(func=cmd_status)
    p = sub.add_parser("seal-now", help="seal the open audit batch now and anchor it")
    p.set_defaults(func=cmd_seal_now)
    args = parser.parse_args(argv)
    return int(args.func(args))


def install_main(argv: list[str] | None = None) -> int:
    parser = _parser("blockos install")
    parser.add_argument("target", help="stagingId or installer path")
    return cmd_install(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(agent_main())
