#!/usr/bin/env python3
# reads docs/spec/vectors/fido without any Rust, against vault-format-2.md's fido rule
# checks: canonical CBOR, rpIdHash, UP and UV, webauthn.get over the table hash, the signature over ad || SHA-256(cd) (ES256 from x || y, EdDSA)
# a refused case has to fail only the check expect.txt names. a failed check prints FAIL and the reason, exit 1
# usage: python3 check_fido.py
import base64, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from check_composite import decode, enc, sha

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fido")


# every check this fails, not just the first, so a refused case shows it breaks only the rule it's about
def fails(obj, vault, table, rp, signer):
    ad, cd, sig = obj["ad"], obj["cd"], obj["sig"]
    bad = []
    if obj["t"] != "table-sig" or obj["v"] != 1 or obj["vault"] != vault or obj["kind"] != "fido":
        bad.append("object")
    if obj["table"] != table or obj["signer"] != signer["id"]:
        bad.append("signer")
    if len(ad) < 37 or ad[:32] != sha(rp.encode()):
        bad.append("rp")
    if len(ad) < 37 or ad[32] & 0x05 != 0x05:
        bad.append("flags")
    client = json.loads(cd)
    challenge = base64.urlsafe_b64encode(table).rstrip(b"=").decode()
    if client.get("type") != "webauthn.get" or client.get("challenge") != challenge:
        bad.append("challenge")
    signed = ad + sha(cd)
    try:
        if signer["alg"] == -7:
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + signer["pub"])
            pk.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        elif signer["alg"] == -8:
            Ed25519PublicKey.from_public_bytes(signer["pub"]).verify(sig, signed)
        else:
            bad.append("sig")
    except (InvalidSignature, ValueError):
        bad.append("sig")
    return bad


def main():
    vault = table = rp = None
    signers, cases = {}, []
    for line in open(os.path.join(ROOT, "expect.txt")):
        w = line.split()
        if w[0] == "vault":
            vault = bytes.fromhex(w[1])
        elif w[0] == "table":
            table = bytes.fromhex(w[1])
        elif w[0] == "rp":
            rp = w[1]
        elif w[0] == "signer":
            signers[w[1]] = {"id": bytes.fromhex(w[2]), "alg": int(w[4]), "pub": bytes.fromhex(w[8])}
        elif w[0] == "case":
            assert (w[2] == "accept" and len(w) == 3) or (w[2] == "reject" and len(w) == 4), "bad case line: " + line
            cases.append((w[1], w[3:]))
    names = sorted(os.listdir(os.path.join(ROOT, "sigs")))
    if names != sorted(n for n, _ in cases):
        print("FAIL: sigs/ and expect.txt list different cases")
        return 1
    bad = 0
    for name, want in cases:
        raw = open(os.path.join(ROOT, "sigs", name), "rb").read()
        obj = decode(raw)
        if enc(obj) != raw:
            print(f"FAIL {name}: not canonical")
            bad += 1
            continue
        got = fails(obj, vault, table, rp, signers[name.split("-")[0]])
        if got != want:
            print(f"FAIL {name}: expected {' '.join(want) or 'accept'}, got {' '.join(got) or 'accept'}")
            bad += 1
    if bad:
        return 1
    print(f"ok: {len(cases)} fido table signatures accepted, or refused by the one check expected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
