"""Turns results/e2b_damage.csv into data series for fig_damage.tex.

Output: results/e2b_<code>_<level>.dat (columns: damage rate). Then: pdflatex fig_damage.tex
"""
import csv
from collections import defaultdict
from pathlib import Path

res = Path(__file__).parent / "results"
series = defaultdict(list)
for r in csv.DictReader(open(res / "e2b_damage.csv")):
    series[(r["code"], r["level"])].append(r)
for (code, level), rs in series.items():
    rs.sort(key=lambda r: float(r["damage_pct"]))
    with open(res / f"e2b_{code}_{level}.dat", "w") as f:
        f.write("damage rate\n")
        for r in rs:
            f.write(f"{r['damage_pct']} {r['rate']}\n")
    print(code, level, rs[0]["version"], " ".join(f"{r['damage_pct']}:{r['rate']}" for r in rs))
