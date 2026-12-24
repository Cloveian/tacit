#!/usr/bin/env python3
# reads docs/spec/vectors/composite without any of the Rust: decodes every object, checks it is canonical CBOR (re-encodes to the same
# bytes), checks the names, the entry and summary signatures, the table's key check values, decrypts every entry value and compares
# it with expect.txt, checks the device's index slot, the passkey and a request log line, and the .diag twins have to match. `--diag`
# writes them instead.
# not covered here: the HPKE key seals, Argon2id, the recovery split (RFC 9180 / RFC 9106 vectors and shamir.py cover those)
# usage: python3 check_composite.py [--diag]
import hashlib, hmac, os, struct, sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

ROOT = os.environ.get("TACIT_VECTOR_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "composite")


# ---- CBOR, definite lengths only, map keys in encoded-bytes order
def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("too big")


def enc(v):
    if v is None:
        return b"\xf6"
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


def dec(b, at=0):
    ib = b[at]
    major, ai = ib >> 5, ib & 31
    at += 1
    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        size = 1 << (ai - 24)
        n = int.from_bytes(b[at : at + size], "big")
        at += size
    else:
        raise ValueError("indefinite or reserved length")
    if major == 0:
        return n, at
    if major in (2, 3):
        raw = b[at : at + n]
        if len(raw) != n:
            raise ValueError("short")
        return (raw if major == 2 else raw.decode()), at + n
    if major == 4:
        out = []
        for _ in range(n):
            x, at = dec(b, at)
            out.append(x)
        return out, at
    if major == 5:
        out = {}
        for _ in range(n):
            k, at = dec(b, at)
            x, at = dec(b, at)
            out[k] = x
        return out, at
    if major == 7 and ai in (20, 21, 22):
        return {20: False, 21: True, 22: None}[ai], at
    raise ValueError("unsupported item")


def decode(b):
    v, end = dec(b)
    assert end == len(b), "trailing bytes"
    assert enc(v) == b, "not the canonical encoding"
    return v


def diag(v, pad=0):
    sp = "  " * (pad + 1)
    if v is None:
        return "null"
    if v is True or v is False:
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, bytes):
        return "h'" + v.hex() + "'"
    if isinstance(v, str):
        return '"' + v + '"'
    if isinstance(v, list):
        if not v:
            return "[]"
        return "[\n" + ",\n".join(sp + diag(x, pad + 1) for x in v) + "\n" + "  " * pad + "]"
    pairs = sorted((enc(k), k, x) for k, x in v.items())
    return "{\n" + ",\n".join(sp + diag(k, pad + 1) + ": " + diag(x, pad + 1) for _, k, x in pairs) + "\n" + "  " * pad + "}"


# ---- the primitives, written out again
def sha(b):
    return hashlib.sha256(b).digest()


def hkdf(ikm, info, n=32):
    prk = hmac.new(b"\0" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def label(purpose, *ctx):
    return enc(["tacit v1 " + purpose] + list(ctx))


def rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def hchacha20(key, n16):
    s = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", n16))

    def qr(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def open_sealed(key, vault, ep, kind, aad, sealed):
    n, ct, c = sealed["n"], sealed["ct"], sealed["c"]
    ck = hkdf(key, label("content commit", vault, ep, kind))
    assert hmac.compare_digest(hmac.new(ck, n + ct, hashlib.sha256).digest(), c), "commitment"
    return ChaCha20Poly1305(hchacha20(key, n[:16])).decrypt(b"\0\0\0\0" + n[16:], ct, aad)


def open_value(key, vault, ep, kind, entry, field, sealed):
    return open_sealed(key, vault, ep, kind, label("content", vault, ep, kind, entry, field), sealed)


# a request log detail (tacitd.md, Request log), under the index key with the rest of its line as AAD
def open_log(key, vault, ep, time, request, client, outcome, sealed):
    return open_sealed(key, vault, ep, 0, label("request log", vault, ep, time, request, client, outcome), sealed)


# ---- the files
def files(sub):
    base = os.path.join(ROOT, sub)
    for d, _, names in sorted(os.walk(base)):
        for f in sorted(names):
            if not f.endswith(".diag"):
                p = os.path.join(d, f)
                yield os.path.relpath(p, ROOT), open(p, "rb").read()


def expect():
    out = {"value": [], "deleted": [], "key": {}, "log": []}
    for line in open(os.path.join(ROOT, "expect.txt")).read().splitlines():
        w = line.split(" ", 3)
        if w[0] == "key":
            out["key"][int(w[2])] = bytes.fromhex(w[3])
        elif w[0] == "value":
            out["value"].append((bytes.fromhex(w[1]), w[2], w[3].encode()))
        elif w[0] == "value-hex":
            out["value"].append((bytes.fromhex(w[1]), w[2], bytes.fromhex(w[3])))
        elif w[0] == "log":
            out["log"].append(line.split(" ", 7)[1:])
        elif w[0] == "deleted":
            out["deleted"].append(bytes.fromhex(w[1]))
        else:
            out[w[0]] = line.split(" ", 1)[1]
    return out


def verify_sig(pk, purpose, vault, obj):
    body = {k: v for k, v in obj.items() if k != "sig"}
    h = sha(enc(body))
    Ed25519PublicKey.from_public_bytes(pk).verify(obj["sig"], label(purpose, vault, h))


def main():
    want_diag = "--diag" in sys.argv
    ex = expect()
    vault = bytes.fromhex(ex["vault"])
    ok = []
    docs = {}
    for path, raw in [x for sub in ("tables", "seals", "entries", "summaries", "manifests") for x in files(sub)]:
        obj = decode(raw)
        assert obj["vault"] == vault and obj["v"] == 1, path
        assert os.path.basename(path).split(".")[-1] == sha(raw).hex(), "name of " + path
        docs[path] = obj
        twin = os.path.join(ROOT, path + ".diag")
        if want_diag:
            open(twin, "w").write(diag(obj) + "\n")
        else:
            assert open(twin).read() == diag(obj) + "\n", "stale .diag for " + path
        where = os.path.dirname(path).split("/")[1:]
        owner = {"entries": obj.get("id"), "summaries": obj.get("dev")}.get(path.split("/")[0])
        assert not owner or where == [owner.hex()], "directory of " + path
    ok.append(f"{len(docs)} objects decode, are canonical, and are named by their hash")

    (table,) = [o for p, o in docs.items() if p.startswith("tables")]
    assert table["next"] is None and table["floor"]["cut"] == [] and len(table["epochs"]) == 1
    epoch = table["epochs"][0]
    for kind, key in ex["key"].items():
        ck = sha(hkdf(key, label("content commit", vault, 1, kind)))
        assert epoch["ck"][kind] == ck, f"check value of key {kind}"
    ok.append("every epoch 1 key matches the table's check value")

    device = table["devices"][0]
    assert device["id"].hex() == ex["device"]
    mine = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ex["device-sign-seed"])).public_key()
    assert mine.public_bytes(Encoding.Raw, PublicFormat.Raw) == device["sign"], "device key is not the seed's"
    seen = {}
    live, dead, counters = {}, set(), []
    for path, e in docs.items():
        if e["t"] == "entry":
            verify_sig(device["sign"], "entry signature", vault, e)
            counters.append(e["n"])
            for v in e["vals"]:
                plain = open_value(ex["key"][v["k"]], vault, v["ep"], v["k"], e["id"], v["f"], v["ct"])
                seen[(e["id"], v["f"], plain)] = v["vv"]
                live[(e["id"], v["f"])] = max(live.get((e["id"], v["f"]), v["vv"]), v["vv"])
            if e["del"] is not None:
                dead.add(e["id"])
                seen[(e["id"], "del", b"")] = e["del"]
        elif e["t"] == "summary":
            verify_sig(device["sign"], "summary signature", vault, e)
            assert e["n"] == len(counters) + 1, "summary counter"
            assert e["tab"].hex() == [p for p in docs if p.startswith("tables")][0].split("/")[-1]
    for e_id, f, plain in ex["value"]:
        assert (e_id, f, plain) in seen, f"missing {f}"
    for e_id in ex["deleted"]:
        assert (e_id, "del", b"") in seen, "no tombstone"
    ok.append("entry and summary signatures verify, every value opens and says what expect.txt says")

    # the device's index slot (tacitd.md, Session): a `device` slot of its own with the index key alone
    slots = {s["id"]: s for s in table["slots"]}
    own = [slots[i] for i in device["slots"]]
    assert sorted(s["kind"] for s in own) == ["device", "device-pin"], "the device's slots"
    (index_slot,) = [s for s in own if s["kind"] == "device"]
    assert index_slot["keys"] == [0], "the index slot holds the index alone"
    index_pub = X25519PrivateKey.from_private_bytes(bytes.fromhex(ex["device-index-scalar"])).public_key()
    assert index_pub.public_bytes(Encoding.Raw, PublicFormat.Raw) == index_slot["pub"], "index slot key is not the scalar's"
    seals = [o for p, o in docs.items() if p.startswith("seals/" + index_slot["id"].hex() + "/")]
    assert [s["kind"] for s in seals] == [0], "one seal, of the index key, for the index slot"
    (pin_slot,) = [s for s in own if s["kind"] == "device-pin"]
    pin_pub = X25519PrivateKey.from_private_bytes(bytes.fromhex(ex["device-slot-scalar"])).public_key()
    assert pin_pub.public_bytes(Encoding.Raw, PublicFormat.Raw) == pin_slot["pub"], "device + PIN slot key is not the scalar's"
    ok.append("the device's two slots are its scalars' keys, and the index slot holds the index key alone")

    # the passkey (vault-format-2.md, What an entry holds): index fields under the index key, its key under the UV key as a P-256 scalar
    passkeys = [e for e in docs.values() if e["t"] == "entry" and any(v["f"] == "cred" for v in e["vals"])]
    assert passkeys, "no passkey"
    for e in passkeys:
        indexed = [v["k"] for v in e["vals"] if v["f"] in ("rp", "cred", "user", "username", "display")]
        assert all(k == 0 for k in indexed), "a passkey's index fields sit under the index key"
        (key,) = [v for v in e["vals"] if v["f"] == "key"]
        assert key["k"] == 2, "a passkey marked UV keeps its key under the UV key"
        scalar = open_value(ex["key"][2], vault, key["ep"], 2, e["id"], "key", key["ct"])
        ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
    ok.append("the passkey's index fields open under the index key, its key under the UV key, and it is a P-256 key")

    for time, request, client, outcome, ep, sealed, plain in ex["log"]:
        got = open_log(ex["key"][0], vault, int(ep), int(time), request, client, outcome, decode(bytes.fromhex(sealed)))
        assert got == plain.encode(), "log detail"
        try:
            open_log(ex["key"][0], vault, int(ep), int(time), request, client, "no", decode(bytes.fromhex(sealed)))
            raise AssertionError("a log detail opened on an edited line")
        except InvalidTag:
            pass
    ok.append("the request log line's detail opens under the index key, and not once its line is edited")

    (manifest,) = [o for p, o in docs.items() if p.startswith("manifests")]
    want = sorted((e, f, vv) for (e, f), vv in live.items() if e not in dead)
    assert want == sorted((i["e"], i["f"], i["vv"]) for i in manifest["items"]), "manifest items"
    ok.append("the manifest lists the live fields at their latest version")
    print("\n".join("ok: " + x for x in ok))


if __name__ == "__main__":
    main()
