# 2. Offline system: format and processes

## Container ("Matryoshka" model)

![Matryoshka container](img/matryoshka.png)

| Mode | Container | Signed by | Use |
|---|---|---|---|
| A – Root-only (direct trust) | `{payload, payload_sig}` | Root | closed systems, one organization |
| B – Root + App (certificate chain) | `{payload, payload_sig, cert, cert_sig}` | payload by the App, certificate by the Root | delegation to departments and devices |

Certificate fields: `iss` (issuer), `sub` (subject, e.g. a device), `alg`, `pub` (App public key,
32 bytes), `nbf` (optional), `exp` (mandatory). The exact format is in the
[main README, section 16](../README.md#16-data-format-v2).

Every signature covers a role context followed by the data:

| Role | Context |
|---|---|
| Root signs a payload (Mode A) | `SecureQR/v2/root-payload\0` |
| App signs a payload (Mode B) | `SecureQR/v2/app-payload\0` |
| Root signs a certificate | `SecureQR/v2/cert\0` (certificate in deterministic CBOR) |

`v2` in these strings is the version of the container format, not of the repository.

## Generation

1. Sign the payload (Root key in Mode A, App key in Mode B).
2. Build the CBOR container.
3. Compress it with ZLIB, level 9.
4. Encode it as Base64.
5. Render the smallest QR version that fits (at most version 26).

## Verification (fail-fast)

1. Decode the symbol, Base64 and ZLIB (at most 64 KiB).
2. Parse CBOR and validate the strict schema.
3. Detect the mode; apply the policy (`--require-chain`).
4. Mode B: verify the certificate signature with the Root public key.
5. Mode B: check `alg` and the validity window (`nbf`, `exp`).
6. Verify the payload signature.
7. Show the content and the trust mode, or a warning.

## Scenarios of the paper

![Codes of both modes](img/scenario-codes.png)

| | Mode A | Mode B |
|---|---|---|
| Payload | `Welcome to the PWrcampus (Direct Mode)!` (39 B) | `Access to laboratory W4N-K34 granted.` (37 B) |
| CBOR container | 128 B | 314 B |
| After ZLIB | 133 B | 314 B |
| Base64 text | 180 characters | 420 characters |
| QR code (level L) | version 8 | version 13 |

Codes and complete tool output: [`experiments/scenarios/`](../experiments/scenarios/)
(`create_a.txt`, `create_b.txt`, `read_a.txt`, `read_b.txt`).

![Reader output for both modes](img/reader-output.png)

The first prototype (branch `v1.0.0`) processed the same two payloads. Its output is kept for
comparison; "Raw Data Size" in the generator output is the size of the CBOR container before
compression.

| | Generation | Verification |
|---|---|---|
| Mode A | ![v1 create A](img/v1-create-mode-a.png) | ![v1 read A](img/v1-read-mode-a.png) |
| Mode B | ![v1 create B](img/v1-create-mode-b.png) | ![v1 read B](img/v1-read-mode-b.png) |

## Attack on a container without role contexts

![Cross-mode signature reuse](img/cross-mode-attack.png)

The forgery uses only the public certificate and its signature. Scripts and output:
[`experiments/cross_mode_demo.py`](../experiments/cross_mode_demo.py),
[`experiments/scenarios/attack/`](../experiments/scenarios/attack/).

## Key management and payload guidelines

- The Root private key stays offline (air-gapped or HSM) and signs only certificates in Mode B.
- App keys are generated per device or department; their certificates have a bounded validity.
- Offline verifiers cannot learn about revocation, so the validity window bounds the damage of a
  stolen App key.
- A new Root key requires an update of the verifier.
- Keep payloads short (60–100 bytes), e.g. with a short URL on the issuer's own domain.
- ZLIB helps for text; signatures, keys and random tokens do not compress.
