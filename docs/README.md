# Technical supplement

Supplement to the paper *"Secure QR Codes: Authenticity Verification via EdDSA Signatures and CBOR
Certificates"* (W. Jonderko, W. Wodo), manuscript version 3.0.2. It collects technical material that
is not needed to follow the argument of the paper but gives the reader the full context.

| Part | Content | Paper |
|---|---|---|
| [1. QR code background](01-qr-background.md) | symbol anatomy, encoding modes, versions, error correction, bitstream, masking, capacity, Base64 | Section 2.1, 4.4 |
| [2. Offline system: format and processes](02-offline-system.md) | container, trust modes, generation and verification step by step, commands, output, key management | Section 4, 7.2 |
| [3. Hybrid Web PKI (concept)](03-hybrid-web-pki.md) | hierarchy, code format, JWKS, verification flow, revocation, open points | Section 5 |
| [4. Experiments and figures](04-experiments.md) | what each experiment measures, figures, where the raw data are | Section 7 |

The hybrid part is a **proposed concept**; it is not implemented in this repository.
Installation and all commands are described in the [main README](../README.md).
