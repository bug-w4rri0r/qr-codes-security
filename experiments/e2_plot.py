"""Turns results/e2_readability.csv into data series for the pgfplots figure and prints the
smallest image size with a success rate of at least 95% for every code and level.

Output: results/e2_<code>_<level>.dat (columns: pixels rate px_per_module), results/e2_threshold.csv
Then:   pdflatex fig_readability.tex  (in this folder)
"""
import csv
from collections import defaultdict
from pathlib import Path

res = Path(__file__).parent / "results"
rows = list(csv.DictReader(open(res / "e2_readability.csv")))
series = defaultdict(list)
for r in rows:
    series[(r["code"], r["level"])].append(r)

thr = []
for (code, level), rs in series.items():
    rs.sort(key=lambda r: int(r["pixels"]))
    with open(res / f"e2_{code}_{level}.dat", "w") as f:
        f.write("pixels rate ppm\n")
        for r in rs:
            f.write(f"{r['pixels']} {r['rate']} {r['px_per_module']}\n")
    ok = [r for r in rs if float(r["rate"]) >= 0.95]
    first = ok[0] if ok else None
    thr.append({"code": code, "level": level, "version": rs[0]["version"],
                "min_pixels_95": first["pixels"] if first else ">max",
                "px_per_module_at_95": first["px_per_module"] if first else ""})
with open(res / "e2_threshold.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(thr[0]))
    w.writeheader(); w.writerows(thr)
for t in thr:
    print(t)
