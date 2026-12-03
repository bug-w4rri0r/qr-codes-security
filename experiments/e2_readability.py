"""E2 -- simulated scanning robustness.

Question: at the same printed size, how much harder is a signed code to read than a plain one?
Codes (the same text the PoC stores):
  plain    the payload alone ("Access to laboratory W4N-K34 granted."), no signature
  mode_a   genuine Mode A code of the paper (Base64 text, 180 chars)
  mode_b   genuine Mode B code of the paper (Base64 text, 420 chars)
Each code is rendered at error level L, M, Q and H (smallest version per level, quiet zone 4).

Camera model per trial: the symbol (incl. quiet zone) is resampled to S pixels across
(S = image size of the code on the sensor), rotated by a random angle in [-15, 15] deg,
perspective-warped by up to 6% of S per corner, blurred with a Gaussian of sigma 0.6 px,
corrupted with Gaussian noise (sigma 6 grey levels) and JPEG-compressed (quality 75).
A trial succeeds if OpenCV's QRCodeDetector, or QRCodeDetectorAruco as fallback (as in the v2
reader), returns exactly the encoded text. 40 trials per (code, level, S), fixed seed.

Output: results/e2_readability.csv (one row per code, level, S) and results/e2_env.json
"""
import csv
import json
import random

import cv2
import numpy as np
import segno

from common import args, environment

TRIALS = 40
SIZES = (80, 120, 160, 200, 250, 300, 350, 400, 450, 500, 600, 700)
LEVELS = ("L", "M", "Q", "H")


def render(text, level):
    qr = segno.make_qr(text, error=level, boost_error=False)
    m = np.array([[0 if px else 255 for px in row] for row in qr.matrix_iter(scale=1, border=4)], dtype=np.uint8)
    return qr.version, m


def camera(mat, s, rng):
    n = mat.shape[0]
    big = cv2.resize(mat, (n * 8, n * 8), interpolation=cv2.INTER_NEAREST)
    img = cv2.resize(big, (s, s), interpolation=cv2.INTER_AREA)
    pad = s // 2
    canvas = np.full((s + 2 * pad, s + 2 * pad), 255, np.uint8)
    canvas[pad:pad + s, pad:pad + s] = img
    h, w = canvas.shape
    rot = cv2.getRotationMatrix2D((w / 2, h / 2), rng.uniform(-15, 15), 1.0)
    canvas = cv2.warpAffine(canvas, rot, (w, h), borderValue=255)
    j = 0.06 * s
    src = np.float32([[pad, pad], [pad + s, pad], [pad + s, pad + s], [pad, pad + s]])
    dst = src + np.float32([[rng.uniform(-j, j), rng.uniform(-j, j)] for _ in range(4)])
    canvas = cv2.warpPerspective(canvas, cv2.getPerspectiveTransform(src, dst), (w, h), borderValue=255)
    canvas = cv2.GaussianBlur(canvas, (0, 0), 0.6)
    noise = np.random.default_rng(rng.randrange(1 << 30)).normal(0, 6, canvas.shape)
    canvas = np.clip(canvas.astype(np.float32) + noise, 0, 255).astype(np.uint8)
    ok, enc = cv2.imencode(".jpg", canvas, [cv2.IMWRITE_JPEG_QUALITY, 75])
    return cv2.imdecode(enc, cv2.IMREAD_GRAYSCALE)


def decode(img, classic, aruco):
    text, _, _ = classic.detectAndDecode(img)
    if not text:
        text, _, _ = aruco.detectAndDecode(img)
    return text


def main():
    import base64
    import zlib
    import cbor2

    a = args()
    from pathlib import Path
    img = Path(a.images)
    reader = cv2.QRCodeDetector()
    texts = {}
    for key, name in (("mode_a", "qr_pwr_campus_direct.png"), ("mode_b", "qr_w4n_k34_chain.png")):
        t, _, _ = reader.detectAndDecode(cv2.imread(str(img / name)))
        texts[key] = t
    payload = cbor2.loads(zlib.decompress(base64.b64decode(texts["mode_b"])))["payload"].decode()
    texts = {"plain": payload, **texts}

    classic, aruco = cv2.QRCodeDetector(), cv2.QRCodeDetectorAruco()
    rng = random.Random(20261128)
    rows = []
    for key, text in texts.items():
        for level in LEVELS:
            version, mat = render(text, level)
            modules = mat.shape[0]
            for s in SIZES:
                ok = sum(decode(camera(mat, s, rng), classic, aruco) == text for _ in range(TRIALS))
                rows.append({"code": key, "chars": len(text), "level": level, "version": version,
                             "modules_with_quiet_zone": modules, "pixels": s,
                             "px_per_module": round(s / modules, 2), "trials": TRIALS, "success": ok,
                             "rate": round(ok / TRIALS, 3)})
                print(rows[-1])
    with open(a.out / "e2_readability.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    json.dump({"env": environment(), "trials": TRIALS, "sizes": SIZES, "seed": 20261128},
              open(a.out / "e2_env.json", "w"), indent=2)


if __name__ == "__main__":
    main()
