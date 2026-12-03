"""E1 -- size of the signed package and the resulting QR version.

Part A: the two genuine codes of the paper (decoded from documentation/*.png):
        CBOR, ZLIB and Base64 sizes; QR version at L/M/Q/H for the Base64 text (as in the PoC)
        and for the raw compressed bytes in byte mode (the "Binary Mode" of Section 4.3).
Part B: the same Mode B content with the App certificate as X.509 DER (Ed25519, ECDSA P-256,
        RSA-2048), signed by a Root of the same algorithm; package = CBOR [payload, sig, cert_der].
Fresh keys are generated for Part B; no key of the paper is used.

Part B is repeated RUNS = 50 times with fresh keys; the summary reports median sizes, the most
frequent QR version and its range over the runs.

Output: results/e1_paper_codes.csv, results/e1_x509_comparison.csv (summary), results/e1_x509_runs.csv
"""
import base64
import csv
import statistics
from collections import Counter
import datetime as dt
import zlib

import cbor2
import cv2
import segno
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from common import args, b64_zlib

LEVELS = ("L", "M", "Q", "H")
RUNS = 50


def version(data, level):
    try:
        return segno.make_qr(data, error=level, boost_error=False).version
    except Exception:
        return ">40"


def decode_png(path):
    text, _, _ = cv2.QRCodeDetector().detectAndDecode(cv2.imread(str(path)))
    return text


def x509_package(alg, payload, iss, sub, nbf, exp, profile="minimal"):
    if alg == "Ed25519":
        root, app = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
        h = None
    elif alg == "ECDSA P-256":
        root, app = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        h = hashes.SHA256()
    else:
        root, app = rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 2048)
        h = hashes.SHA256()
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, sub)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, iss)]))
         .public_key(app.public_key())
         .serial_number(x509.random_serial_number() if profile == "typical" else 1)
         .not_valid_before(nbf).not_valid_after(exp))
    if profile == "typical":
        # Extensions that RFC 5280 profiles commonly require for an end-entity signing
        # certificate; random 128-bit serial as recommended by CA/B Forum practice.
        b = (b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False,
                                          key_agreement=False, key_cert_sign=False, crl_sign=False,
                                          encipher_only=False, decipher_only=False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(app.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()),
                            critical=False))
    cert = b.sign(root, h)
    der = cert.public_bytes(serialization.Encoding.DER)
    if alg == "Ed25519":
        sig = app.sign(payload)
    elif alg == "ECDSA P-256":
        sig = app.sign(payload, ec.ECDSA(hashes.SHA256()))
    else:
        from cryptography.hazmat.primitives.asymmetric import padding
        sig = app.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    return der, sig, cbor2.dumps([payload, sig, der])


def main():
    a = args()
    from pathlib import Path
    img = Path(a.images)

    rows = []
    genuine = {}
    for mode, name in (("A (Root-only)", "qr_pwr_campus_direct.png"), ("B (Root+App)", "qr_w4n_k34_chain.png")):
        text = decode_png(img / name)
        packed = base64.b64decode(text)
        raw = zlib.decompress(packed)
        c = cbor2.loads(raw)
        genuine[mode] = c
        row = {"mode": mode, "payload_B": len(c["payload"]), "cbor_B": len(raw), "zlib_B": len(packed),
               "base64_chars": len(text), "base64_overhead_pct": round(100 * (len(text) / len(packed) - 1), 1)}
        for L in LEVELS:
            row[f"v_base64_{L}"] = version(text, L)
            row[f"v_binary_{L}"] = version(packed, L)
        rows.append(row)
    with open(a.out / "e1_paper_codes.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)

    cert = genuine["B (Root+App)"]["cert"]
    payload = genuine["B (Root+App)"]["payload"]
    nbf = dt.datetime(2025, 10, 1, tzinfo=dt.timezone.utc)
    exp = dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)
    ours = cbor2.dumps(genuine["B (Root+App)"])
    comp = [{"package": "Ed25519 + CBOR certificate (this work)", "signature_B": 64,
             "certificate_B": len(cbor2.dumps(cert)) + 64, "package_B": len(ours)}]
    def measure(row, raw):
        packed = zlib.compress(raw, 9)
        text = base64.b64encode(packed).decode()
        row["zlib_B"] = len(packed)
        row["base64_chars"] = len(text)
        for L in LEVELS:
            row[f"v_base64_{L}"] = version(text, L)
            row[f"v_binary_{L}"] = version(packed, L)
        return row

    measure(comp[0], ours)
    comp[0]["runs"] = 1
    # Keys, ECDSA/RSA signatures and the random serial differ per run, which changes the
    # package by a few bytes and can move a code across a version boundary. Hence RUNS
    # repetitions: per-run rows in e1_x509_runs.csv, medians and version ranges in the summary.
    runs = []
    for i in range(RUNS):
        for profile in ("minimal", "typical"):
            for alg in ("Ed25519", "ECDSA P-256", "RSA-2048"):
                der, sig, pkg = x509_package(alg, payload, cert["iss"], cert["sub"], nbf, exp, profile)
                runs.append(measure({"run": i, "package": f"{alg} + X.509 DER ({profile})",
                                     "signature_B": len(sig), "certificate_B": len(der),
                                     "package_B": len(pkg)}, pkg))
    with open(a.out / "e1_x509_runs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(runs[0]))
        w.writeheader(); w.writerows(runs)

    def vkey(v):
        return 41 if v == ">40" else int(v)

    for name in dict.fromkeys(r["package"] for r in runs):
        rs = [r for r in runs if r["package"] == name]
        row = {"package": name, "runs": len(rs)}
        for k in ("signature_B", "certificate_B", "package_B", "zlib_B", "base64_chars"):
            row[k] = int(statistics.median(r[k] for r in rs))
        for k in [f"v_{e}_{L}" for L in LEVELS for e in ("base64", "binary")]:
            vals = [r[k] for r in rs]
            row[k] = Counter(vals).most_common(1)[0][0]
            lo, hi = min(vals, key=vkey), max(vals, key=vkey)
            row[k + "_range"] = f"{lo}-{hi}" if lo != hi else f"{lo}"
        comp.append(row)
    fields = list(dict.fromkeys(k for r in comp for k in r))
    with open(a.out / "e1_x509_comparison.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(comp)
    for r in rows + comp:
        print(r)


if __name__ == "__main__":
    main()
