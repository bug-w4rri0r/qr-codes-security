"""E3 -- attack test matrix: original reader (v1.0.0) vs. hardened reader (v2.0.0).

Every case is a container that an attacker can produce, or that a careless issuer could
issue, in the format of the reader under test (v1 format for v1, v2 format for v2), built
with fresh test keys: Root, App, App2 and an attacker key. The text a QR code would carry
(CBOR -> ZLIB -> Base64) is passed through each reader's own decoding and verification
logic. For v1, the decoding steps are copied from qr-read.py (scan_qr, lines 297-317) and the
verification is the module's own verify_trust_chain(); for v2, secureqr.core.decode_text()
and verify_container() are used. "accept" means the reader reports the code as authentic.

Case 0b, the cross-mode reuse on the genuine paper code with a QR image, is in
../demo-figures (cross_mode_demo.py).

Output: results/e3_attacks.csv
"""
import base64
import csv
import time
import tracemalloc
import zlib

import cbor2
from cryptography.hazmat.primitives.asymmetric import ed25519

from common import args, b64_zlib, load_v1_reader, quiet

NOW = int(time.time())


def v1_decode(text):
    # Steps of v1 qr-read.py scan_qr(): Base64 -> ZLIB (unbounded) -> CBOR (no schema).
    raw_bytes = base64.b64decode(text)
    try:
        cbor_data = zlib.decompress(raw_bytes)
    except zlib.error:
        cbor_data = raw_bytes
    return cbor2.loads(cbor_data), len(cbor_data)


def run_v1(mod, text, roots):
    try:
        c, n = v1_decode(text)
        ok, msg, _ = quiet(mod.verify_trust_chain, c, roots)
        return ("accept" if ok else "reject"), (msg if not ok else ""), n
    except Exception as e:
        return "error", f"{type(e).__name__}: {e}"[:120], None


def run_v2(core, text, roots, require_chain=False):
    try:
        c, st = core.decode_text(text)
        r = core.verify_container(c, roots, now=NOW, require_chain=require_chain)
        return ("accept" if r.ok else "reject"), r.reason, st["cbor"]
    except core.SecureQRError as e:
        return "reject", f"input rejected: {e}"[:120], None
    except Exception as e:
        return "error", f"{type(e).__name__}: {e}"[:120], None


def main():
    a = args()
    from secureqr import core
    v1 = load_v1_reader(a.v1)

    root, app, app2, evil = (ed25519.Ed25519PrivateKey.generate() for _ in range(4))
    pub = lambda k: core.raw_public_bytes(k.public_key())
    roots = [root.public_key()]

    def cert(sub, key, nbf="2025-10-01", exp="2030-12-31", **over):
        c = {"iss": "Test-Root", "sub": sub, "alg": "Ed25519", "pub": pub(key)}
        if nbf is not None:
            c["nbf"] = nbf
        if exp is not None:
            c["exp"] = exp
        c.update(over)
        return c

    P = b"https://city.example/pay/zone-A/meter-12"

    # format-specific signing (v1: no context, insertion-order CBOR; v2: contexts, canonical CBOR)
    def mode_a(fmt, payload=P, key=root):
        ctx = b"" if fmt == 1 else core.CTX_ROOT_PAYLOAD
        return {"payload": payload, "payload_sig": key.sign(ctx + payload)}

    def mode_b(fmt, c, payload=P, app_key=app, root_key=root):
        cert_msg = cbor2.dumps(c) if fmt == 1 else core.signed_cert_message(c)
        ctx = b"" if fmt == 1 else core.CTX_APP_PAYLOAD
        return {"payload": payload, "payload_sig": app_key.sign(ctx + payload),
                "cert": c, "cert_sig": root_key.sign(cert_msg)}

    def cases(fmt):
        good_b = mode_b(fmt, cert("Meter-12", app))
        other_b = mode_b(fmt, cert("Meter-99", app2), app_key=app2)
        cert_bytes = cbor2.dumps(good_b["cert"]) if fmt == 1 else core.encode_cert(good_b["cert"])
        tampered = dict(good_b, payload=P.replace(b"zone-A", b"zone-X"))
        bomb_payload = b"\x00" * 2_000_000
        bomb = cbor2.dumps(mode_a(fmt, payload=bomb_payload, key=evil))
        yield "C1", "Genuine Mode A code", "--", mode_a(fmt), False
        yield "C2", "Genuine Mode B code", "--", good_b, False
        yield "C3", "Payload modified after signing", "G2", tampered, False
        yield "C4", "Code signed with the attacker's own key (Mode A)", "G1", mode_a(fmt, key=evil), False
        yield "C5", "Attacker key with a self-made certificate", "G1", \
            mode_b(fmt, cert("Meter-12", evil), app_key=evil, root_key=evil), False
        yield "C6", "Cross-mode reuse: {CBOR(cert), cert_sig} as Mode A", "G1", \
            {"payload": cert_bytes, "payload_sig": good_b["cert_sig"]}, False
        yield "C7", "Certificate stripped from a Mode B code", "G1, G3", \
            {"payload": good_b["payload"], "payload_sig": good_b["payload_sig"]}, False
        yield "C8", "Certificate of another device spliced in", "G1", \
            dict(good_b, cert=other_b["cert"], cert_sig=other_b["cert_sig"]), False
        yield "C9", "Expired certificate (exp in the past)", "G3", \
            mode_b(fmt, cert("Meter-12", app, nbf="2020-01-01", exp="2021-12-31")), False
        yield "C10", "Certificate without exp, issued by the Root", "G3", \
            mode_b(fmt, cert("Meter-12", app, exp=None)), False
        yield "C11", "Certificate with unparseable exp (31/12/2020)", "G3", \
            mode_b(fmt, cert("Meter-12", app, exp="31/12/2020")), False
        yield "C12", "Malformed container (payload_sig 63 bytes)", "G4", \
            dict(mode_a(fmt), payload_sig=mode_a(fmt)["payload_sig"][:63]), False
        yield "C13", "Wrong types (payload as text string)", "G4", \
            {"payload": P.decode(), "payload_sig": mode_a(fmt)["payload_sig"]}, False
        yield "C14", "Decompression bomb (2 MB of zeros, attacker key)", "G4", bomb, True
        yield "C15", "Mode A code where policy requires a chain", "policy", mode_a(fmt), False

    rows = []
    results = {}
    for fmt, label in ((1, "v1.0.0"), (2, "v2.0.0")):
        for cid, name, goal, obj, is_raw in cases(fmt):
            raw = obj if is_raw else cbor2.dumps(obj)
            text = b64_zlib(raw)
            tracemalloc.start()
            t0 = time.perf_counter()
            if fmt == 1:
                verdict, reason, n = run_v1(v1, text, roots)
            else:
                verdict, reason, n = run_v2(core, text, roots, require_chain=(cid == "C15"))
            dt_ms = (time.perf_counter() - t0) * 1000
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            results[(cid, label)] = verdict
            rows.append({"case": cid, "description": name, "goal": goal, "reader": label,
                         "qr_text_chars": len(text), "verdict": verdict, "reason": reason,
                         "decompressed_bytes": n if n is not None else "", "time_ms": round(dt_ms, 2),
                         "peak_memory_kB": round(peak / 1024)})
            print(rows[-1])
    with open(a.out / "e3_attacks.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)


if __name__ == "__main__":
    main()
