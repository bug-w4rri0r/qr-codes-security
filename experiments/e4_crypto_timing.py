"""E4 -- computation time of Ed25519, ECDSA P-256 and RSA-2048 (same library, same machine).

Answers the reviewer question "why Ed25519 over ECDSA-P256, quantitatively". For each scheme:
signing and verification of the 37-byte Mode B payload, and the verification of a full
Mode B chain (certificate signature + payload signature) as the reader does it.
ITER operations per repeat, REPEATS repeats; the median of the repeats is reported (time per
operation in microseconds and operations per second). Library: pyca/cryptography (OpenSSL).

Output: results/e4_crypto_timing.csv, results/e4_env.json
"""
import csv
import json
import statistics
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from common import args, environment

ITER, REPEATS = 2000, 7
MSG = b"Access to laboratory W4N-K34 granted."
CERT = b"\xa6" + bytes(107)   # stand-in for the 108-byte CBOR certificate (content does not affect timing)


def make(name):
    if name == "Ed25519":
        k = ed25519.Ed25519PrivateKey.generate()
        pk = k.public_key()
        return k, (lambda m: k.sign(m)), (lambda s, m: pk.verify(s, m))
    if name == "ECDSA P-256":
        k = ec.generate_private_key(ec.SECP256R1())
        alg = ec.ECDSA(hashes.SHA256())
        pk = k.public_key()
        return k, (lambda m: k.sign(m, alg)), (lambda s, m: pk.verify(s, m, alg))
    k = rsa.generate_private_key(65537, 2048)
    pad, h = padding.PKCS1v15(), hashes.SHA256()
    pk = k.public_key()
    return k, (lambda m: k.sign(m, pad, h)), (lambda s, m: pk.verify(s, m, pad, h))


def bench(fn):
    times = []
    for _ in range(REPEATS):
        t0 = time.perf_counter()
        for _ in range(ITER):
            fn()
        times.append((time.perf_counter() - t0) / ITER)
    return statistics.median(times)


def main():
    a = args()
    rows = []
    for name in ("Ed25519", "ECDSA P-256", "RSA-2048"):
        _, sign, verify = make(name)
        _, sign_root, verify_root = make(name)
        sig = sign(MSG)
        cert_sig = sign_root(CERT)
        # public-key objects are created once, as a reader would cache the Root key
        t_sign = bench(lambda: sign(MSG))
        t_ver = bench(lambda: verify(sig, MSG))
        t_chain = bench(lambda: (verify_root(cert_sig, CERT), verify(sig, MSG)))
        rows.append({"scheme": name,
                     "sign_us": round(t_sign * 1e6, 1), "sign_ops_s": round(1 / t_sign),
                     "verify_us": round(t_ver * 1e6, 1), "verify_ops_s": round(1 / t_ver),
                     "chain_verify_us": round(t_chain * 1e6, 1), "chain_verify_ops_s": round(1 / t_chain),
                     "iterations": ITER, "repeats": REPEATS})
        print(rows[-1])
    with open(a.out / "e4_crypto_timing.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    json.dump({"env": environment(), "iterations": ITER, "repeats": REPEATS},
              open(a.out / "e4_env.json", "w"), indent=2)


if __name__ == "__main__":
    main()
