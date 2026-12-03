# Secure QR Codes with Ed25519 Signatures and CBOR Certificates

Reference implementation for the paper "Secure QR Codes: Authenticity Verification via EdDSA
Signatures and CBOR Certificates" (W. Jonderko, W. Wodo, Wrocław University of Science and Technology).

This branch only points to the versions. Each manuscript version has its own branch:

| Branch | Manuscript version | Content |
|---|---|---|
| [`v1.0.0`](../../tree/v1.0.0) | v1 | original prototype |
| [`v2.0.0`](../../tree/v2.0.0) | v2 | hardened implementation (container format v2), tests, benchmarks |
| [`v3.0.0`](../../tree/v3.0.0) | v3.0.0 | v2.0.0 + experiments (security tests, size, scanning simulation) |
| [`v3.0.1`](../../tree/v3.0.1) | v3.0.1 | v3.0.0 + fair baselines, signature timing, damaged-code simulation |
| [`v3.0.2`](../../tree/v3.0.2) | v3.0.2 | **latest:** v3.0.1 + technical supplement (`docs/`) |

Start with the README of the latest branch:

```bash
git clone https://github.com/bug-w4rri0r/qr-codes-security.git
cd qr-codes-security
git switch v3.0.2
```
