# 3. Hybrid Web PKI (concept)

> **Status:** proposed concept, not implemented and not evaluated. The examples below illustrate the
> proposal and are not a specification.

The offline system cannot revoke a key before its certificate expires, and the embedded certificate
makes the code dense. The hybrid part moves the certificate chain to the web: the verifier reads the
issuer's public keys from a well-known location.

![Hybrid Web PKI](img/hybrid-web-pki.png)

## Trust hierarchy

1. **Root Trust Anchor** – central authority; its public key is embedded in the verifier.
2. **Issuer** – municipality or service provider; its key is endorsed by the Root.
3. **Leaf device** – e.g. a parking meter; holds its own private key.

A **Central Trust Registry** lists the domains that are authorized to act as issuers.

## Code format

```text
https://wroclaw.pl/pay/123#kid=m12&sig=<86 Base64url characters>
```

The fragment is not sent to the web server. A native camera opens the URL as before; a compliant
verifier checks the signature first. The text has 125 characters:

| Level | L | M | Q | H |
|---|---|---|---|---|
| QR version, URL with signature | 6 | 8 | 9 | 11 |
| QR version, offline Mode B (for comparison) | 13 | 16 | 19 | 22 |

(computed with segno, byte mode)

## Published keys

`https://wroclaw.pl/.well-known/jwks.json` (RFC 7517, RFC 8615; Ed25519 keys as in RFC 8037):

```json
{ "keys": [ { "kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": "m12", "x": "<public key, Base64url>" } ] }
```

Only **public** keys are published. `security.txt` is not used; it is reserved for vulnerability
disclosure (RFC 9116).

## Verification

1. Extract the URL, `kid` and signature.
2. Take the domain from the URL and check it against the registry.
3. Fetch the key set over HTTPS, or use a fresh cached copy.
4. Check that the issuer key is endorsed by the Root Trust Anchor.
5. Verify the signature over the URL with the key `kid`.
6. Show the verified issuer and the URL, or a warning, before the URL is opened.

## Revocation

The issuer removes the key from the key set. Verifiers see this when they refresh the set, so the
cache lifetime bounds the delay.

## Open points

- encoding of the Root endorsement and of the registry, and their update process;
- role context and canonical form of the signed URL;
- revocation delay and server load under realistic caching;
- behaviour of unmodified camera applications with long fragments;
- removal of the fragment by an attacker (only a compliant verifier can notice it);
- derivation of signing keys from existing TLS certificates.

## Diagrams of the first manuscript versions

| Verification flow | Compatibility with native cameras |
|---|---|
| ![first version](img/hybrid-first-version.png) | ![camera compatibility](img/hybrid-camera-compatibility.png) |
