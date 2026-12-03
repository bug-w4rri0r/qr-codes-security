# Changelog

## v3.0.2 (2026-12-03)

- `docs/`: technical supplement to manuscript v3.0.2. Tools, container format and results unchanged.

## v3.0.1 (2026-11-28)

Experiments of manuscript v3.0.1; tools and container format unchanged.

- `experiments/e1b_fair_baselines.py`: same container with ECDSA P-256 and RSA-2048; COSE_Sign1 + CWT.
- `experiments/e4_crypto_timing.py`: Ed25519 vs. ECDSA P-256 vs. RSA-2048 timing.
- `experiments/e2b_damage.py`: simulated decoding of partially occluded codes.
- `experiments/scenarios/`: the manuscript's scenario codes generated with the current tools.
- `experiments/results/pipeline_*.json`: pipeline benchmark of this version.

## v3.0.0 (2026-11-28)

Experiments of the revised manuscript; tools and container format unchanged from v2.0.0.

- `experiments/e3_attacks.py`: 15 containers through the v1.0.0 and v2.0.0 readers.
- `experiments/cross_mode_demo.py`: forged Root-Only code from the paper's Mode B code.
- `experiments/e1_size.py`: package size and QR version vs. X.509 (50 runs).
- `experiments/e2_readability.py`: simulated scanning robustness.
- README: experiments section; warning that `--legacy-v1` accepts the cross-mode forgery.

## v2.0 (2026-11-04)

Aligned with the paper "Secure QR Codes: Authenticity Verification via EdDSA Signatures and CBOR
Certificates"; closes gaps between its threat model and the v1 code. The QR container keeps the
v1 structure and sizes (Scenario 1: QR v8, CBOR 128 B; Scenario 2: QR v13, CBOR 314 B).

### Security
- Domain-separated Ed25519 signatures for Root payloads, App payloads and certificates
  (prevents signature reuse across roles and the certificate-stripping downgrade).
- Certificates signed over deterministic CBOR (RFC 8949 §4.2).
- Fail-closed validity window: mandatory, parseable `exp`; `nbf` optional; `alg` must be Ed25519.
- Strict schema validation before cryptography; validated Base64; bounded ZLIB decompression.
- Trust store loads only `*.pem` files; `--require-chain` option.
- Unverified payloads are not shown unless `--show-untrusted`; exit codes 0 / 2 / 1.
- Optional private-key encryption (`SQR_KEY_PASSPHRASE`); keys are not overwritten without `--force`;
  `qr-create.py` checks that the App key matches the certificate.

### Behaviour
- Separate size report: CBOR, after ZLIB, Base64 length (v1 printed the CBOR size as
  "Raw Data Size (before Base64)").
- `--min-ecc`, `--compress {always,auto,never}`, `--max-version`; defaults unchanged.
- `segno.make_qr` instead of `segno.make` (never a Micro QR).
- OpenCV Aruco QR detector as fallback.
- Output directories are created automatically.
- `--legacy-v1` in `qr-read.py` verifies codes made by v1 tools.

### Debug and reporting
- `--debug` in both tools dumps every stage in full (Base64, ZLIB, CBOR, container fields, the exact
  bytes covered by each signature); the summaries always show the payload and the certificate.
- `scripts/e2e_pipeline.py`: per-code report of what was created and read, summary table,
  `report.json`, own payloads (`--payloads`, UTF-8 BOM ignored), negative attack cases (`--negative`).
- `cert_gen/show_cert.py`: shows a certificate and checks its Root signature and validity window.
- `qr-read.py` usage errors exit with 1, so exit code 2 always means "verification failed".

### Reproducibility
- `reproduce_paper.py`: runs both scenarios of the paper and compares the results.
- `benchmarks/`: raw Ed25519 and full-pipeline benchmarks (perf_counter, environment report,
  JSON output), end-to-end CLI run; original paper scripts archived in `benchmarks/paper_v1/`.
- `tests/`: 35 unittest cases (standard library only).
- `requirements.txt` with pinned versions, verified by a clean install in a fresh virtual environment
  (opencv-python 4.14.0.94 + numpy 2.3.5; 4.12 requires numpy < 2.3, which has no Python 3.14 wheel);
  `.gitignore` no longer hides it.
- README rewritten as a step-by-step guide (environment per OS, PKI file roles, both scenarios with
  real output, examples, troubleshooting, cheat sheet); commands, payloads and dates match the paper.

### Project structure
- All logic moved into the `secureqr` package (`core`, `debug`, `cli/*`); `qr-create.py`,
  `qr-read.py` and `cert_gen/*.py` are thin entry scripts, so the commands used in the paper are
  unchanged. No more `sys.path` manipulation outside the entry scripts.
- `pyproject.toml`: installable package (`pip install .`) with console commands `secureqr-create`,
  `secureqr-read`, `secureqr-keygen`, `secureqr-issue-cert`, `secureqr-show-cert`; `--version` in all tools.
- `scripts/e2e_pipeline.py` (was `benchmarks/e2e_cli_pipeline.py`); `examples/` with sample payloads
  and the unsigned plain-QR baseline (was `scanner/`); duplicate `how_to_run.md` files removed.
- Runner scripts call the repository tools directly instead of copying them into work folders.
- GitHub Actions CI (Linux and Windows, Python 3.11–3.14), `CITATION.cff`, `.gitattributes`.

### Incompatible
- v2 readers reject v1 codes unless `--legacy-v1`; v1 certificates must be re-issued.
- `create_cose_cert.py` now requires `--iss` and `--not-after`.
