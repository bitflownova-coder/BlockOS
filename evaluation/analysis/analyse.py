"""Analysis (docs/12 section 2): every chart and table comes from the raw CSVs of one run folder, nothing else.

    python -m evaluation.analysis.analyse evaluation/results/<run>

Writes <run>/charts/*.png, <run>/summary.md and <run>/nfr.json. Statistics: mean, SD, p50, p95, p99, min, max, and
the 95 % CI of the mean from a bootstrap with 10,000 resamples (numpy, seeded).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

SEED = 20261005
RESAMPLES = 10_000
NS_PER_MS = 1e6


def stats(values: Any, scale: float = 1.0) -> dict[str, float]:
    a = np.asarray(values, dtype=float) / scale
    rng = np.random.default_rng(SEED)
    means = (
        rng.choice(a, size=(RESAMPLES, a.size), replace=True).mean(axis=1)
        if a.size > 1
        else np.array([a.mean()])
    )
    return {"n": int(a.size), "mean": float(a.mean()), "sd": float(a.std(ddof=1)) if a.size > 1 else 0.0,
            "p50": float(np.percentile(a, 50)), "p95": float(np.percentile(a, 95)), "p99": float(np.percentile(a, 99)),
            "min": float(a.min()), "max": float(a.max()), "ci95_low": float(np.percentile(means, 2.5)),
            "ci95_high": float(np.percentile(means, 97.5))}  # fmt: skip


def table(rows: list[dict[str, Any]], columns: list[str], digits: int = 2) -> str:
    def cell(v: Any) -> str:
        return f"{v:.{digits}f}" if isinstance(v, float) else str(v)

    out = ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    out += ["| " + " | ".join(cell(r.get(c, "")) for c in columns) + " |" for r in rows]
    return "\n".join(out)


class Analysis:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.charts = root / "charts"
        self.charts.mkdir(exist_ok=True)
        self.md: list[str] = []
        self.nfr: dict[str, dict[str, Any]] = {}

    def save(self, fig: Any, name: str) -> str:
        fig.tight_layout()
        fig.savefig(self.charts / f"{name}.png", dpi=150)
        plt.close(fig)
        return f"charts/{name}.png"

    def section(self, title: str, *parts: str) -> None:
        self.md += [f"## {title}", "", *[p + "\n" for p in parts]]

    # ------------------------------------------------------------------ E1
    def e1(self) -> None:
        d = self.root / "E1"
        if not d.exists():
            return
        lat = pd.concat([pd.read_csv(p) for p in sorted(d.glob("latency_*.csv"))])
        rows = []
        for (size, cond), g in lat.groupby(["size", "condition"], sort=False):
            rows.append({"size": size, "condition": cond, **{f"lookup {k}": v for k, v in stats(g["lookup_ns"], NS_PER_MS).items()
                                                            if k in ("mean", "sd", "p50", "p95")},
                         "hash mean": stats(g["hash_ns"], NS_PER_MS)["mean"],
                         "total p95": stats(g["total_ns"], NS_PER_MS)["p95"]})  # fmt: skip
        fig, ax = plt.subplots(figsize=(8, 4))
        groups = [
            (f"{s}\n{c}", g["lookup_ns"] / NS_PER_MS)
            for (s, c), g in lat.groupby(["size", "condition"], sort=False)
        ]
        ax.boxplot([g for _, g in groups], showfliers=False)
        ax.set_xticks(range(1, len(groups) + 1), [label for label, _ in groups], fontsize=7)
        ax.set_ylabel("lookup latency (ms)")
        ax.set_title("E1 lookup latency by condition and artefact size")
        box = self.save(fig, "e1_lookup_boxplot")
        means = lat.groupby(["size", "condition"], sort=False)[["hash_ns", "lookup_ns"]].mean() / NS_PER_MS
        fig, ax = plt.subplots(figsize=(8, 4))
        labels = [f"{s}\n{c}" for s, c in means.index]
        ax.bar(labels, means["hash_ns"], label="hash")
        ax.bar(labels, means["lookup_ns"], bottom=means["hash_ns"], label="lookup")
        ax.set_ylabel("mean ms")
        ax.set_title("E1 verdict latency: hash vs lookup")
        ax.legend()
        ax.tick_params(axis="x", labelsize=7)
        stacked = self.save(fig, "e1_hash_vs_lookup")
        acc = pd.read_csv(d / "accuracy.csv")
        pivot = acc.assign(ok=acc["correct"].map({"True": 1.0, "False": 0.0, True: 1.0, False: 0.0})).pivot_table(
            index="scenario", columns=["db_state", "condition"], values="ok", aggfunc="first", sort=False)  # fmt: skip
        fig, ax = plt.subplots(figsize=(9, 5))
        ax.imshow(pivot.fillna(0.5).to_numpy(), cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
        ax.set_yticks(range(len(pivot.index)), pivot.index, fontsize=7)
        ax.set_xticks(range(len(pivot.columns)), [f"{a}\n{b}" for a, b in pivot.columns], fontsize=7)
        ax.set_title("E1 verdict correctness (green correct, red wrong, yellow n/a)")
        heat = self.save(fig, "e1_accuracy_heatmap")
        wrong = acc[acc["correct"].astype(str) == "False"]
        gk_rows = []
        for p in sorted(d.glob("gatekeeper_*.csv")):
            g = pd.read_csv(p)
            gk_rows.append({"size": g["size"].iloc[0], **{k: v for k, v in stats(g["verdict_ns"], NS_PER_MS).items()
                                                         if k in ("n", "mean", "p50", "p95", "max")}})  # fmt: skip
        largest = gk_rows[-1] if gk_rows else None
        if largest is not None:
            # criterion decided by the project owner (2026-09-26): the WORST case must meet the target, not a percentile
            self.nfr["NFR-001"] = {
                "target": "gatekeeper verdict <= 2 s (<= 50 MB), stable staged file -> stored verdict",
                "criterion": "worst case (max over all runs and sizes) <= 2000 ms",
                "measured": f"max {max(r['max'] for r in gk_rows):.1f} ms; p95 {largest['p95']:.1f} ms ({largest['size']})",
                "met": max(r["max"] for r in gk_rows) <= 2000.0,
                "source": "E1 gatekeeper_*.csv (TEST-PERF-001)",
            }
        self.section("E1 — verification latency and verdict accuracy",
                     table(rows, ["size", "condition", "lookup mean", "lookup sd", "lookup p50", "lookup p95", "hash mean",
                                  "total p95"]) + "\n\n(milliseconds)",
                     f"![]({box})", f"![]({stacked})", f"![]({heat})",
                     "Incorrect verdicts: " + ("none" if wrong.empty else "\n\n" + table(
                         wrong.to_dict("records"), ["scenario", "db_state", "condition", "expected", "verdict"])),
                     "Gatekeeper end to end (TEST-PERF-001):\n\n" + table(gk_rows, ["size", "n", "mean", "p50", "p95", "max"]))  # fmt: skip

    # ------------------------------------------------------------------ E2
    def e2(self) -> None:
        p = self.root / "E2" / "anchoring.csv"
        if not p.exists():
            return
        a = pd.read_csv(p)
        g = a.groupby("batch_size").agg(tx=("tx_count", "mean"), gas=("total_gas", "mean"), gas_event=("gas_per_event", "mean"),
                                        wall_s=("wall_time_ns", lambda s: s.mean() / 1e9),
                                        confirm_ms=("mean_confirm_ns", lambda s: s.mean() / NS_PER_MS),
                                        merkle_ms=("merkle_cpu_ns", lambda s: s.mean() / NS_PER_MS),
                                        reps=("repetition", "count")).reset_index()  # fmt: skip
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar(g["batch_size"].astype(str), g["gas_event"])
        ax.set_yscale("log")
        ax.set_xlabel("batch size N")
        ax.set_ylabel("gas per event (log)")
        ax.set_title("E2 gas per event")
        gas = self.save(fig, "e2_gas_per_event")
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(g["batch_size"], g["tx"], marker="o")
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_xlabel("batch size N")
        ax.set_ylabel("transactions per 1,000 events")
        ax.set_title("E2 transaction count vs N")
        txs = self.save(fig, "e2_tx_count")
        self.section("E2 — anchoring strategy", table(g.to_dict("records"), ["batch_size", "reps", "tx", "gas", "gas_event", "wall_s",
                                                                            "confirm_ms", "merkle_ms"]), f"![]({gas})", f"![]({txs})")  # fmt: skip

    # ------------------------------------------------------------------ E3
    def e3(self) -> None:
        p = self.root / "E3" / "cases.csv"
        if not p.exists():
            return
        c = pd.read_csv(p)
        systems = ("db_only", "blockos", "blockos_spool")
        det = []
        for attack, g in c.groupby("attack", sort=False):
            det.append(
                {
                    "attack": attack,
                    "cases": len(g),
                    **{s: float(g[f"{s}_detected"].astype(str).eq("True").mean()) for s in systems},
                }
            )
        fig, ax = plt.subplots(figsize=(8, 4))
        width = 0.25
        x = np.arange(len(det))
        for i, s in enumerate(systems):
            ax.bar(x + i * width, [r[s] for r in det], width, label=s)
        ax.set_xticks(x + width, [r["attack"] for r in det])
        ax.set_ylabel("detection rate (controls: false-positive rate)")
        ax.set_title("E3 detection by attack and system")
        ax.legend(ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.1))
        bars = self.save(fig, "e3_detection")
        loc = []
        for attack, g in c[c["attack"] != "control"].groupby("attack", sort=False):
            for s in systems:
                counts = g[f"{s}_localisation"].value_counts()
                loc.append(
                    {
                        "attack": attack,
                        "system": s,
                        **{k: int(counts.get(k, 0)) for k in ("exact", "batch", "none")},
                    }
                )
        fig, ax = plt.subplots(figsize=(9, 4))
        labels = [f"{r['attack']}\n{r['system']}" for r in loc]
        bottom = np.zeros(len(loc))
        for k in ("exact", "batch", "none"):
            vals = np.array([r[k] for r in loc])
            ax.bar(labels, vals, bottom=bottom, label=k)
            bottom += vals
        ax.tick_params(axis="x", labelsize=6)
        ax.set_title("E3 localisation class")
        ax.legend(ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.25))
        stacked = self.save(fig, "e3_localisation")
        confusion = []
        for s in systems:
            tampered = c[c["attack"] != "control"][f"{s}_detected"].astype(str).eq("True")
            control = c[c["attack"] == "control"][f"{s}_detected"].astype(str).eq("True")
            confusion.append({"system": s, "TP": int(tampered.sum()), "FN": int((~tampered).sum()),
                              "FP": int(control.sum()), "TN": int((~control).sum())})  # fmt: skip
        self.section("E3 — tamper detection and localisation", table(det, ["attack", "cases", *systems]), f"![]({bars})",
                     table(loc, ["attack", "system", "exact", "batch", "none"]), f"![]({stacked})",
                     "Confusion matrix (tampered vs control):\n\n" + table(confusion, ["system", "TP", "FN", "FP", "TN"]))  # fmt: skip

    # ------------------------------------------------------------------ E4
    def e4(self) -> None:
        p = self.root / "E4" / "samples.csv"
        if not p.exists():
            return
        s = pd.read_csv(p)
        rows = []
        for (cond, run), g in s.groupby(["condition", "run"], sort=False):
            rows.append({"condition": cond, "run": run, "cpu_norm_mean": g["cpu_norm_pct"].mean(),
                         "cpu_norm_p95": g["cpu_norm_pct"].quantile(0.95), "cpu_raw_mean": g["cpu_raw_pct"].mean(),
                         "rss_mean_mb": g["rss_mb"].mean(), "rss_max_mb": g["rss_mb"].max()})  # fmt: skip
        fig, axes = plt.subplots(2, 1, figsize=(9, 6), sharex=True)
        for (cond, run), g in s.groupby(["condition", "run"], sort=False):
            axes[0].plot(g["t_s"], g["cpu_norm_pct"], label=f"{cond} {run}", linewidth=0.8)
            axes[1].plot(g["t_s"], g["rss_mb"], label=f"{cond} {run}", linewidth=0.8)
        axes[0].set_ylabel("CPU % (normalised)")
        axes[1].set_ylabel("RSS MB")
        axes[1].set_xlabel("seconds")
        axes[0].legend(fontsize=6, ncol=3)
        axes[0].set_title("E4 agent overhead")
        ts = self.save(fig, "e4_timeseries")
        idle = s[s["condition"] == "idle"]
        idle_runs = idle.groupby("run")["cpu_norm_pct"].mean()
        self.nfr["NFR-002"] = {"target": "agent CPU < 5 % averaged over 10 min at idle", "criterion": "every idle run's mean < 5 %",
                               "measured": f"idle run means {', '.join(f'{v:.2f} %' for v in idle_runs)} (normalised)",
                               "met": bool((idle_runs < 5.0).all()), "source": "E4 samples.csv"}  # fmt: skip
        self.nfr["NFR-003"] = {"target": "agent resident memory < 150 MB at idle", "criterion": "max idle RSS < 150 MB",
                               "measured": f"max idle RSS {idle['rss_mb'].max():.1f} MB", "met": bool(idle["rss_mb"].max() < 150.0),
                               "source": "E4 samples.csv"}  # fmt: skip
        collectors = json.loads((self.root / "E4" / "collectors.json").read_text(encoding="utf-8"))
        self.section("E4 — agent overhead", table(rows, ["condition", "run", "cpu_norm_mean", "cpu_norm_p95", "cpu_raw_mean",
                                                        "rss_mean_mb", "rss_max_mb"]),
                     f"Collectors: `{json.dumps(collectors)}`", f"![]({ts})")  # fmt: skip

    # ------------------------------------------------------------------ E5
    def e5(self) -> None:
        p = self.root / "E5" / "storage.csv"
        if not p.exists():
            return
        st = pd.read_csv(p)
        per10k = st.assign(**{c: st[c] * 10_000 / st["events"] for c in ("chain_total_bytes", "pg_audit_events_bytes",
                                                                           "pg_audit_batches_bytes", "spool_bytes")})  # fmt: skip
        fig, ax = plt.subplots(figsize=(7, 4))
        cols = ["chain_total_bytes", "pg_audit_events_bytes", "pg_audit_batches_bytes", "spool_bytes"]
        x = np.arange(len(cols))
        for i, (_, r) in enumerate(per10k.iterrows()):
            ax.bar(x + i * 0.4, [r[c] / 1024 for c in cols], 0.4, label=f"N = {r['batch_size']}")
        ax.set_xticks(x + 0.2, ["chain", "PG events", "PG batches", "spool"])
        ax.set_ylabel("KiB per 10,000 events")
        ax.set_title("E5 storage by location")
        ax.legend()
        bars = self.save(fig, "e5_storage")
        rel = self.root / "E5" / "release_registration.csv"
        rel_md = table(pd.read_csv(rel).to_dict("records"), ["artefact", "artefact_bytes", "raw_tx_bytes", "log_data_bytes",
                                                             "log_topic_bytes", "slot_bytes", "gas"]) if rel.exists() else ""  # fmt: skip
        self.section("E5 — storage growth", table(per10k.to_dict("records"), ["batch_size", "events", "transactions", *cols]) +
                     "\n\n(bytes per 10,000 events)", f"![]({bars})", "Release registration on chain vs artefact size:\n\n" + rel_md)  # fmt: skip

    # ------------------------------------------------------------------ E6
    def e6(self) -> None:
        p = self.root / "E6" / "runs.csv"
        if not p.exists():
            return
        r = pd.read_csv(p)
        g = r.groupby("devices").agg(runs=("run", "count"), events_per_s=("events_per_s", "mean"),
                                     min_events_per_s=("events_per_s", "min"), p95_request_ms=("p95_request_ms", "mean"),
                                     errors=("errors", "sum")).reset_index()  # fmt: skip
        fig, ax = plt.subplots(figsize=(5, 4))
        ax.bar(g["devices"].astype(str), g["events_per_s"])
        ax.axhline(200, color="red", linestyle="--", label="NFR-006 target")
        ax.set_xlabel("concurrent devices")
        ax.set_ylabel("events/s (mean of runs)")
        ax.set_title("E6 ingest throughput")
        ax.legend()
        bars = self.save(fig, "e6_throughput")
        worst = float(r["events_per_s"].min())
        self.nfr["NFR-006"] = {"target": "ingest >= 200 events/s sustained", "criterion": "every run (1 and 4 devices) >= 200 events/s with 0 errors",
                               "measured": f"lowest run {worst:.0f} events/s; errors {int(r['errors'].sum())}",
                               "met": worst >= 200.0 and int(r["errors"].sum()) == 0, "source": "E6 runs.csv"}  # fmt: skip
        self.section("E6 — ingest throughput", table(g.to_dict("records"), ["devices", "runs", "events_per_s", "min_events_per_s",
                                                                           "p95_request_ms", "errors"]), f"![]({bars})")  # fmt: skip

    # ------------------------------------------------------------------ dashboard (Playwright: TEST-PERF-004/005)
    def perf(self) -> None:
        # latency targets are judged on the worst case, like NFR-001 (project owner's decision, 2026-09-26)
        d = self.root / "perf"
        rows = []
        p4 = d / "perf_004.csv"
        if p4.exists():
            a = pd.read_csv(p4)
            st = stats(a["latency_ms"])
            rows.append({"test": "TEST-PERF-004 alert propagation (ms)", **st})
            self.nfr["NFR-004"] = {"target": "alert propagation (ingest -> visible in the dashboard) < 3 s",
                                   "criterion": "worst case (max) < 3000 ms", "measured": f"p95 {st['p95']:.0f} ms, max {st['max']:.0f} ms",
                                   "met": st["max"] < 3000.0, "source": "perf/perf_004.csv (TEST-PERF-004)"}  # fmt: skip
        p5 = d / "perf_005.csv"
        if p5.exists():
            a = pd.read_csv(p5)
            st = stats(a["render_ms"])
            rows.append({"test": "TEST-PERF-005 timeline render, 10 000 events (ms)", **st})
            self.nfr["NFR-007"] = {"target": "list pages render in <= 2 s for 10,000 rows (server-side pagination)",
                                   "criterion": "worst case (max) <= 2000 ms", "measured": f"p95 {st['p95']:.0f} ms, max {st['max']:.0f} ms",
                                   "met": st["max"] <= 2000.0, "source": "perf/perf_005.csv (TEST-PERF-005)"}  # fmt: skip
        p8 = d / "demo_008.csv"
        if p8.exists():
            a = pd.read_csv(p8)
            worst = float(a["seconds"].max())
            rows.append({"test": "TEST-DEMO-008 reset_demo duration (s)", **stats(a["seconds"])})
            self.nfr["NFR-005"] = {"target": "scripts/reset_demo completes in < 2 min", "criterion": "every measured reset < 120 s",
                                   "measured": ", ".join(f"{v:.1f} s" for v in a["seconds"]), "met": worst < 120.0,
                                   "source": "perf/demo_008.csv (TEST-DEMO-008, scripts/certify_env.py reset)"}  # fmt: skip
        if rows:
            self.section(
                "Dashboard and environment measurements",
                table(rows, ["test", "n", "mean", "sd", "p50", "p95", "max"]),
            )

    def write(self) -> None:
        env = (
            json.loads((self.root / "env.json").read_text(encoding="utf-8"))
            if (self.root / "env.json").exists()
            else {}
        )
        head = ["# Evaluation results", "", f"Run `{self.root.name}`. Environment: `{json.dumps(env)}`", "",
                "Generated by `evaluation/analysis/analyse.py` from the raw CSVs in this folder only.", ""]  # fmt: skip
        nfr_rows = [
            {"NFR": k, **v, "met": "met" if v["met"] else "NOT met"} for k, v in sorted(self.nfr.items())
        ]
        head += [
            "## NFR TARGETS measured in this run",
            "",
            table(nfr_rows, ["NFR", "target", "criterion", "measured", "met", "source"]),
            "",
        ]
        dev = self.root / "DEVIATIONS.md"
        if dev.exists():
            head += ["See DEVIATIONS.md for recorded departures from the docs/12 methodology.", ""]
        (self.root / "summary.md").write_text("\n".join(head + self.md), encoding="utf-8")
        (self.root / "nfr.json").write_text(json.dumps(self.nfr, indent=2), encoding="utf-8")


def analyse(root: Path) -> dict[str, dict[str, Any]]:
    a = Analysis(root)
    for step in (a.e1, a.e2, a.e3, a.e4, a.e5, a.e6, a.perf):
        step()
    a.write()
    return a.nfr


if __name__ == "__main__":
    print(json.dumps(analyse(Path(sys.argv[1])), indent=2))
