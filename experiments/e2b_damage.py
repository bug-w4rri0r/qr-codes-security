"""E2b -- partially damaged codes: decoding success against the occluded fraction of the symbol.

Answers the reviewer question on "partially damaged QR codes or varying error correction
levels". Codes as in E2 (unsigned payload, Mode A, Mode B; levels L, M, Q, H). In each trial
one random axis-aligned square patch, covering p % of the symbol area (quiet zone excluded),
is painted white (glare, scratch, torn label) or black (dirt, marker) with equal probability,
at a random position inside the symbol. The damaged symbol then goes through the E2 camera
model at S = 800 pixels across, large enough that image size does not limit decoding
(Fig. 7 / e2_threshold.csv), so failures come from the damage. 40 trials per point, fixed seed.

Output: results/e2b_damage.csv, results/e2b_threshold.csv (largest p with >= 95 % success)
"""
import base64
import csv
import random
import zlib

import cbor2
import cv2
import numpy as np

from common import args
from e2_readability import LEVELS, camera, decode, render

TRIALS = 40
S = 800
DAMAGE = (0, 2, 4, 6, 8, 10, 12, 15, 20, 25)


def damage(mat, pct, rng):
    m = mat.copy()
    n = m.shape[0] - 8          # symbol without the 4-module quiet zone on each side
    if pct <= 0:
        return m
    side = max(1, round(n * (pct / 100) ** 0.5))
    x, y = rng.randrange(0, n - side + 1), rng.randrange(0, n - side + 1)
    m[4 + y:4 + y + side, 4 + x:4 + x + side] = 255 if rng.random() < 0.5 else 0
    return m


def main():
    a = args()
    reader = cv2.QRCodeDetector()
    texts = {}
    for key, name in (("mode_a", "qr_pwr_campus_direct.png"), ("mode_b", "qr_w4n_k34_chain.png")):
        t, _, _ = reader.detectAndDecode(cv2.imread(str(a.images / name)))
        texts[key] = t
    payload = cbor2.loads(zlib.decompress(base64.b64decode(texts["mode_b"])))["payload"].decode()
    texts = {"plain": payload, **texts}

    classic, aruco = cv2.QRCodeDetector(), cv2.QRCodeDetectorAruco()
    rng = random.Random(20261129)
    rows = []
    for key, text in texts.items():
        for level in LEVELS:
            version, mat = render(text, level)
            for pct in DAMAGE:
                ok = sum(decode(camera(damage(mat, pct, rng), S, rng), classic, aruco) == text
                         for _ in range(TRIALS))
                rows.append({"code": key, "level": level, "version": version, "damage_pct": pct,
                             "trials": TRIALS, "success": ok, "rate": round(ok / TRIALS, 3)})
                print(rows[-1], flush=True)
    with open(a.out / "e2b_damage.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    thr = []
    for key in texts:
        for level in LEVELS:
            rs = [r for r in rows if r["code"] == key and r["level"] == level]
            ok = [r["damage_pct"] for r in rs if r["rate"] >= 0.95]
            thr.append({"code": key, "level": level, "version": rs[0]["version"],
                        "max_damage_pct_95": max(ok) if ok else 0})
    with open(a.out / "e2b_threshold.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(thr[0]))
        w.writeheader(); w.writerows(thr)


if __name__ == "__main__":
    main()
