"""E1b -- fair baselines: the same container format for every signature scheme, and COSE.

Answers the reviewer request that RSA and ECDSA be compared under the same serialization
as the proposed design. For the Mode B content of the paper (payload, issuer, subject, nbf,
exp) we build:

  1. this work: Ed25519, container {payload, payload_sig, cert, cert_sig}, CBOR certificate
     {iss, sub, alg, pub, nbf, exp} -- exactly the v2/v3 format;
  2. the same container and certificate schema with ECDSA P-256 (raw r||s signatures,
     64 bytes; public key as SEC1 compressed point, 33 bytes) and with RSA-2048
     (PKCS#1 v1.5 signatures, 256 bytes; public key as DER SubjectPublicKeyInfo);
  3. COSE: the payload as COSE_Sign1 (RFC 9052) and the certificate as a CWT (RFC 8392)
     COSE_Sign1 with claims iss(1), sub(2), exp(4), nbf(5) and a cnf(8) COSE_Key, for Ed25519
     (alg -8) and ECDSA P-256 (alg -7); package = CBOR array [cwt, payload_cose_sign1].
     Signatures are computed over the RFC 9052 Sig_structure.

All sizes are deterministic (fixed-size signatures; dates as in the paper), so one run suffices.
Output: results/e1b_fair_baselines.csv
"""
import base64
import calendar
import csv
import datetime as dt
import zlib

import cbor2
import segno
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from common import args

LEVELS = ("L", "M", "Q", "H")
PAYLOAD = b"Access to laboratory W4N-K34 granted."
ISS, SUB, NBF, EXP = "PWr-Campus", "W4N-K34", "2025-10-01", "2030-12-31"


def version(data, level):
    try:
        return segno.make_qr(data, error=level, boost_error=False).version
    except Exception:
        return ">40"


class Scheme:
    def __init__(self, name):
        self.name = name
        if name == "Ed25519":
            self.root, self.app = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
        elif name == "ECDSA P-256":
            self.root, self.app = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        else:
            self.root, self.app = rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 2048)

    def sign(self, key, msg):
        if self.name == "Ed25519":
            return key.sign(msg)
        if self.name == "ECDSA P-256":
            r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA256())))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return key.sign(msg, padding.PKCS1v15(), hashes.SHA256())

    def pub(self, key):
        p = key.public_key()
        if self.name == "Ed25519":
            return p.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if self.name == "ECDSA P-256":
            return p.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
        return p.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def our_container(s):
    cert = {"iss": ISS, "sub": SUB, "alg": s.name, "pub": s.pub(s.app), "nbf": NBF, "exp": EXP}
    cert_sig = s.sign(s.root, b"SecureQR/v2/cert\x00" + cbor2.dumps(cert, canonical=True))
    payload_sig = s.sign(s.app, b"SecureQR/v2/app-payload\x00" + PAYLOAD)
    c = {"payload": PAYLOAD, "payload_sig": payload_sig, "cert": cert, "cert_sig": cert_sig}
    return cbor2.dumps(c), len(cbor2.dumps(cert)) + len(cert_sig)


def ts(day):
    return calendar.timegm(dt.datetime.strptime(day, "%Y-%m-%d").timetuple())


def cose_sign1(s, key, alg, payload, kid=None):
    protected = cbor2.dumps({1: alg})
    unprotected = {4: kid} if kid else {}
    sig_structure = cbor2.dumps(["Signature1", protected, b"", payload])
    return cbor2.CBORTag(18, [protected, unprotected, payload, s.sign(key, sig_structure)])


def cose_package(s):
    alg = -8 if s.name == "Ed25519" else -7
    p = s.app.public_key()
    if s.name == "Ed25519":
        cose_key = {1: 1, -1: 6, -2: s.pub(s.app)}                       # OKP, Ed25519, x
    else:
        n = p.public_numbers()
        cose_key = {1: 2, -1: 1, -2: n.x.to_bytes(32, "big"), -3: True}  # EC2, P-256, x, compressed y sign
    claims = cbor2.dumps({1: ISS, 2: SUB, 4: ts(EXP) + 86399, 5: ts(NBF), 8: {1: cose_key}})
    cwt = cose_sign1(s, s.root, alg, claims)
    msg = cose_sign1(s, s.app, alg, PAYLOAD)
    return cbor2.dumps([cwt, msg]), len(cbor2.dumps(cwt))


def measure(name, raw, cert_size):
    packed = zlib.compress(raw, 9)
    data = packed if len(packed) < len(raw) else raw   # same rule as --compress auto
    text = base64.b64encode(data).decode()
    row = {"package": name, "certificate_B": cert_size, "package_B": len(raw),
           "zlib_used": data is packed, "stored_B": len(data), "base64_chars": len(text)}
    for L in LEVELS:
        row[f"v_base64_{L}"] = version(text, L)
        row[f"v_binary_{L}"] = version(data, L)
    return row


def main():
    a = args()
    rows = []
    for name in ("Ed25519", "ECDSA P-256", "RSA-2048"):
        s = Scheme(name)
        raw, cs = our_container(s)
        rows.append(measure(f"{name}, CBOR certificate (same container)", raw, cs))
    for name in ("Ed25519", "ECDSA P-256"):
        s = Scheme(name)
        raw, cs = cose_package(s)
        rows.append(measure(f"{name}, COSE_Sign1 + CWT certificate", raw, cs))
    with open(a.out / "e1b_fair_baselines.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
