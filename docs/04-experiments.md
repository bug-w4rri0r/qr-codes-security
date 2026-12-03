# 4. Experiments and figures

All experiments concern the offline system. Commands, environment and notes:
[`experiments/README.md`](../experiments/README.md).

| Name | Question | Paper | Raw data |
|---|---|---|---|
| E1 | package size and QR version against X.509 | Table 5 | `e1_paper_codes.csv`, `e1_x509_comparison.csv`, `e1_x509_runs.csv` |
| E1b | same container with ECDSA and RSA; COSE/CWT | Table 5 | `e1b_fair_baselines.csv` |
| E2 | decoding against the image size of the code (simulation) | Fig. 6 | `e2_readability.csv`, `e2_threshold.csv` |
| E2b | decoding against the occluded area (simulation) | Fig. 7 | `e2b_damage.csv`, `e2b_threshold.csv` |
| E3 | attack matrix, naive and proposed verifier | Table 4 | `e3_attacks.csv` |
| E4 | signature timing | Table 6 | `e4_crypto_timing.csv` |
| – | full pipeline | Table 7 | `pipeline_root.json`, `pipeline_chain.json` |
| – | cross-mode forgery | Fig. 5 | `experiments/scenarios/attack/` |

The CSV and JSON files are in [`experiments/results/`](../experiments/results/).

## Image size needed for at least 95 % decoding (pixels across)

| Code | L | M | Q | H |
|---|---|---|---|---|
| Unsigned payload | 160 | 120 | 120 | 160 |
| Mode A | 200 | 200 | 350 | 350 |
| Mode B | 350 | 450 | 450 | 600 |

![Scanning robustness](img/scanning-robustness.png)

Higher levels need a larger version and therefore a larger image, but they tolerate more damage:

![Damage robustness](img/damage-robustness.png)

Both experiments are simulations with 40 trials per point; the tested sizes form a coarse grid, so
thresholds are approximate.
