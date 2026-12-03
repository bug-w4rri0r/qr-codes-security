# Experiments of the revised manuscript

Scripts, inputs and raw results of the evaluation in the revised journal manuscript
("Secure QR Codes: Authenticity Verification via EdDSA Signatures and CBOR Certificates").
Fresh test keys are generated in every run; no private key of the paper is used or needed.

All published results were produced on one laptop (AMD Ryzen 9 PRO 8945HS, Windows 11) with
Python 3.14.0, cryptography 46.0.3, cbor2 5.7.1, segno 1.6.6, opencv-python 4.12.0.88 and
numpy 2.3.5 (2026-11-28).

| Script | What it measures | Results |
|---|---|---|
| `e3_attacks.py` | 15 containers (2 genuine, 13 attack or misuse cases) through the decoding and verification logic of the original reader (v1.0.0) and of the hardened reader (v2.0.0) | `results/e3_attacks.csv` |
| `cross_mode_demo.py` | builds a forged Root-Only code from the certificate and certificate signature of the paper's Mode B code | `results/cross_mode/*.txt` |
| `e1_size.py` | package size and QR version (Base64 and binary, levels L–H) of the paper's codes, and of the same Mode B content with X.509 certificates (Ed25519, ECDSA P-256, RSA-2048; minimal and typical profiles), 50 runs | `results/e1_paper_codes.csv`, `results/e1_x509_comparison.csv`, `results/e1_x509_runs.csv` |
| `e2_readability.py`, `e2_plot.py`, `fig_readability.tex` | simulated decoding success against code size on the image, for the unsigned payload, Mode A and Mode B at levels L–H | `results/e2_readability.csv`, `results/e2_threshold.csv`, `results/e2_*.dat`, `results/e2_env.json` |
| `e1b_fair_baselines.py` (v3.0.1) | the same container and certificate schema with Ed25519, ECDSA P-256 and RSA-2048, and a COSE_Sign1 + CWT encoding of the same chain | `results/e1b_fair_baselines.csv` |
| `e4_crypto_timing.py` (v3.0.1) | signing, verification and full-chain verification time of Ed25519, ECDSA P-256 and RSA-2048 | `results/e4_crypto_timing.csv`, `results/e4_env.json` |
| `e2b_damage.py`, `e2b_plot.py`, `fig_damage.tex` (v3.0.1) | simulated decoding success against the occluded area of the symbol, levels L–H | `results/e2b_damage.csv`, `results/e2b_threshold.csv`, `results/e2b_*.dat` |

Inputs (default `--images`): `scenarios/qr_pwr_campus_direct.png` (Mode A) and
`scenarios/qr_w4n_k34_chain.png` (Mode B), the scenario codes of the manuscript in the current
format. `paper_codes/` keeps the two codes of the first manuscript versions (naive format) for
reference; results up to v3.0.0 were computed with them.

`scenarios/` (v3.0.1) holds the two scenario codes of the manuscript generated with the current
tools (same keys, payloads and certificate fields), together with the generator and reader output
(`create_*.txt`, `read_*.txt`), the same Mode B code in the naive format (`naive_mode_b.png`,
generated with the v1.0.0 tools), and in `attack/` the cross-mode forgeries built from both codes
with the outputs of the naive and the proposed verifier.

## How to run (from the repository root, branch v3.0.1)

```bash
pip install -r requirements.txt
python experiments/e1_size.py
python experiments/e2_readability.py          # about 10 minutes
python experiments/e2_plot.py
python experiments/e1b_fair_baselines.py
python experiments/e4_crypto_timing.py           # run on an idle machine
python experiments/e2b_damage.py                 # about 2 hours
python experiments/e2b_plot.py
```

`e3_attacks.py` needs the original reader. Extract it from the `v1.0.0` branch into a separate folder:

```bash
mkdir ../secureqr-v1 && git archive v1.0.0 | tar -x -C ../secureqr-v1
python experiments/e3_attacks.py --v1 ../secureqr-v1
```

Cross-mode demonstration on the paper's code:

```bash
python experiments/cross_mode_demo.py experiments/paper_codes/qr_w4n_k34_chain.png forged
python qr-read.py --image forged/forged_mode_a.png --trusted-dir <Root public key>               # v2: rejected
python ../secureqr-v1/qr-read.py --image forged/forged_mode_a.png --trusted-dir <Root public key>  # v1: accepted
```

Verifying the paper's codes requires the public key of the paper's Root (`PWr-Campus_pub.pem`),
which is not part of this repository.

## Notes

- **E1.** Keys, ECDSA and RSA signatures and the random serial number differ between runs, so an
  X.509 package varies by a few bytes. Near a capacity boundary this can move the code by one QR
  version. The summary therefore gives median sizes, the most frequent version over 50 runs and
  the observed range (`*_range` columns).
- **E2** is a simulation, not a field test: resampling to S pixels, rotation within ±15°,
  perspective up to 6% of S, Gaussian blur σ = 0.6 px, Gaussian noise σ = 6 grey levels, JPEG
  quality 75; 40 trials per point, seed 20261128. The decoders are OpenCV `QRCodeDetector`, with
  `QRCodeDetectorAruco` as a fallback (as in the v2 reader).
- **E3.** v1 is the original `qr-read.py` imported as a module (its `verify_trust_chain`), with its
  decoding steps copied verbatim; v2 is `secureqr.core.decode_text` and `verify_container`. The
  times in the CSV include the first, warm-up call and are not a benchmark.
