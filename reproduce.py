"""One-command reproduction harness.

    python reproduce.py

Runs the regression suite (identity invariance, episodic persistence,
migration round-trip) and summarises the shipped Figure 5 measurements. The
regression tests are deterministic and assert byte-equal identity hashes; the
Figure 5 latency numbers are wall-clock timings that vary by machine, so they
are reported from the shipped data rather than re-asserted.
"""
from __future__ import annotations

import json
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run_tests() -> bool:
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", str(HERE / "tests")],
        cwd=str(HERE),
    )
    return result.returncode == 0


def summarise_fig5() -> None:
    raw = json.loads((HERE / "data" / "fig5_raw.json").read_text())
    trials = raw["n_trials_per_row_count"]
    print(f"\nFigure 5 shipped measurements ({trials} trials per row count):")
    for n in raw["row_counts"]:
        latency = raw["latency_ms"][str(n)]
        size = raw["bundle_size_bytes"][str(n)]
        print(f"  {n:>7} rows:  "
              f"import-recompute median {statistics.median(latency):6.2f} ms,  "
              f"bundle {statistics.mean(size) / 1024 / 1024:6.2f} MiB")


if __name__ == "__main__":
    ok = run_tests()
    summarise_fig5()
    print("\nAll regression tests passed." if ok else "\nRegression FAILED.")
    sys.exit(0 if ok else 1)
