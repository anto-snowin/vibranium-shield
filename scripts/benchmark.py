"""Measures policy evaluation time on generated Terraform and Kubernetes files.

Usage: python scripts/benchmark.py [services]
"""

import statistics
import sys
from pathlib import Path

from vibranium_shield.scanner import collect, scan_files

services = int(sys.argv[1]) if len(sys.argv) > 1 else 50
base, _ = collect(Path(__file__).parent.parent / "examples" / "insecure")
files = {
    f"service{i}/{path}": text
    for i in range(services)
    for path, text in base.items()
    if path.startswith(("terraform/", "k8s/"))
}
runs = [scan_files(files) for _ in range(10)]
times = sorted(r.duration_ms for r in runs)
print(f"{services} services, {len(files)} files, {sum(map(len, files.values())) / 1000:.0f} KB, "
      f"{len(runs[0].findings)} findings")
print(f"median {statistics.median(times):.0f} ms, slowest {times[-1]:.0f} ms over {len(times)} runs")
