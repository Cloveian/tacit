#!/usr/bin/env python3
# reads docs/spec/vectors/chain without any Rust, against vault-format-2.md
# checks: canonical CBOR named by hash, parent and ver links, signatures against the parent's signers and rule (rules 5 and 6), what each step changes, the fork next to table 5
# not covered: acks (rule 8), resolving a fork, FIDO signers. a failed check prints FAIL and the reason, exit 1
# usage: python3 check_chain.py
import os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from check_composite import decode, enc, label, sha

ROOT = os.environ.get("TACIT_CHAIN_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "chain")


def read(sub):
    base = os.path.join(ROOT, sub)
    for d, _, names in sorted(os.walk(base)):
        for f in sorted(names):
            p = os.path.join(d, f)
            yield os.path.relpath(p, base), open(p, "rb").read()


def canonical(raw, name):
    obj = decode(raw)
    assert enc(obj) == raw, "not canonical: " + name
    assert os.path.basename(name) == sha(raw).hex(), "named by something else: " + name
    return obj


def need(want, key):
    assert key in want, f"expect.txt has no '{key}' line"
    return want[key]


def satisfied(rule, pw, recovery):
    # no security keys in this chain. one recovery key alone counts as no portable factor
    port = len(recovery) if len(recovery) > 1 else 0
    return any((pw or not el["pw"]) and el["sk"] == 0 and port >= el["port"] for el in rule)


def main():
    want = dict(l.split(" ", 1) for l in open(os.path.join(ROOT, "expect.txt")).read().splitlines())
    vault = bytes.fromhex(need(want, "vault"))
    order = need(want, "chain").split(" ")
    assert len(order) == 5, "expect.txt chain has to list the five tables (creation, enrolment, rotation, commit, checkpoint)"
    assert len(set(order)) == 5, "a table is listed twice in expect.txt chain"
    revoked = bytes.fromhex(need(want, "revoked"))
    fork = need(want, "fork")
    assert fork not in order, "the fork is listed in the chain too"
    tables = {}
    for path, raw in read("tables"):
        t = canonical(raw, path)
        assert t["t"] == "slot-table" and t["vault"] == vault, "not a table of this vault: " + path
        tables[path] = t
    sigs = {}
    for path, raw in read("sigs"):
        s = canonical(raw, path)
        assert s["t"] == "table-sig" and s["vault"] == vault and s["kind"] == "ed25519", "not an ed25519 table-sig of this vault: " + path
        assert s["table"].hex() == path.split(os.sep)[0], "sig filed under another table: " + path
        sigs.setdefault(path.split(os.sep)[0], []).append(s)
    assert sorted(tables) == sorted(order + [fork]), "the tables on disk aren't the chain and the fork in expect.txt"
    assert set(sigs) <= set(order + [fork]), "signatures for a table that isn't in the chain or the fork"
    ok = [f"{len(tables)} tables and {sum(map(len, sigs.values()))} signatures are canonical and named by their hash"]

    # links
    chain = [tables[h] for h in order]
    for i in range(1, 5):
        assert chain[i]["parent"] == bytes.fromhex(order[i - 1]), f"parent of table {i + 1} isn't table {i}"
        assert chain[i]["ver"] == chain[i - 1]["ver"] + 1, f"ver of table {i + 1} isn't table {i}'s plus one"
    assert chain[0]["parent"] is None and chain[0]["ver"] == 1, "the first table has a parent or isn't ver 1"
    f = tables[fork]
    assert f["parent"] == bytes.fromhex(order[3]) and f["ver"] == chain[3]["ver"] + 1, "the fork isn't a child of table 4"
    ok.append("the tables link by parent hash, ver counts up from 1, the fork hangs off table 4")

    def verify(sig, signer, h):
        try:
            Ed25519PublicKey.from_public_bytes(signer["pub"]).verify(sig["sig"], label("table signature", vault, sig["table"]))
        except InvalidSignature:
            raise AssertionError(f"signature {sig['signer'].hex()} on table {h} doesn't verify") from None

    # rules 5 and 6. a device would ignroe junk next to a good set, the vector has none so a bad signature is an error here
    steps = [(chain[i - 1], chain[i], order[i], f"table {i + 1}") for i in range(1, 5)] + [(chain[3], f, fork, "the fork")]
    for parent, cur, h, which in steps:
        by_id = {s["id"]: s for s in parent["signers"]}
        signed = {}
        for sig in sigs.get(h, []):
            assert sig["signer"] in by_id or any(s["id"] == sig["signer"] for s in cur["signers"]), f"signature on {which} from a signer nobody lists"
            signed[sig["signer"]] = sig
        pw, recovery = False, set()
        for sid, sig in signed.items():
            if sid in by_id:
                signer = by_id[sid]
                verify(sig, signer, h)
                if signer["kind"] == "password":
                    pw = True
                else:
                    assert signer["kind"] == "recovery-key", "a signer kind this check doesn't read: " + signer["kind"]
                    recovery.add(signer["factor"])
        assert satisfied(parent["rule"], pw, recovery), f"{which} isn't signed by an element of its parent's rule (rule 5)"
        for signer in cur["signers"]:
            if signer["id"] not in by_id:
                assert signer["id"] in signed, f"{which} adds signer {signer['id'].hex()} that didn't sign it (rule 6)"
                verify(signed[signer["id"]], signer, h)
        new_pw = [s for s in cur["signers"] if s["kind"] == "password"]
        if cur["epoch"] > parent["epoch"]:
            assert len(new_pw) == 1 and new_pw[0]["id"] not in by_id, f"{which} raises epoch without replacing the password signer"
        else:
            assert new_pw == [s for s in parent["signers"] if s["kind"] == "password"], f"{which} changes the password signer without a rotation"
    ok.append("every table is signed by an element of its parent's rule, signers new in it signed it too")

    t1, t2, t3, t4, t5 = chain
    # enrolment
    assert [d["id"] for d in t2["devices"]][:1] == [d["id"] for d in t1["devices"]] and len(t2["devices"]) == 2, "table 2 isn't one device enrolled"
    assert t2["epoch"] == t1["epoch"] and t2["signers"] == t1["signers"] and t2["recovery"] == t1["recovery"], "table 2 changes more than the devices"
    # rotation that revokes
    assert t3["epoch"] == t2["epoch"] + 1 and len(t3["epochs"]) == len(t2["epochs"]) + 1, "table 3 isn't a rotation by one epoch"
    assert t3["epochs"][-1]["n"] == t3["epoch"] and t3["next"]["ep"] == t3["epoch"], "table 3's new epoch entry or open checkpoint is at the wrong epoch"
    states = {d["id"]: d["state"] for d in t3["devices"]}
    assert states.get(revoked) == "revoked", "expect.txt revoked isn't a revoked device of table 3"
    assert t3["recovery"]["gen"] == t2["recovery"]["gen"], "a rotation without a new password keeps the recovery section"
    # commit
    assert t4["floor"]["ep"] == t3["next"]["ep"] and t4["floor"]["cut"] == t3["next"]["cut"] and t4["next"] is None, "table 4 isn't a commit of table 3's checkpoint"
    assert revoked in t4["retired"] and all(d["id"] != revoked for d in t4["devices"]), "the commit doesn't retire the revoked device"
    assert [e["n"] for e in t4["epochs"]] == list(range(t4["floor"]["ep"], t4["epoch"] + 1)), "table 4's epochs aren't exactly floor.ep up"
    # a checkpoint opened on top
    assert t5["floor"] == t4["floor"] and t5["next"]["ep"] == t5["epoch"] and t5["retired"] == t4["retired"], "table 5 isn't a checkpoint opened on table 4"
    # the fork: another checkpoint on table 4, over a different cut than table 5's
    assert f["floor"] == t4["floor"] and f["next"]["ep"] == f["epoch"] and f["retired"] == t4["retired"], "the fork isn't a checkpoint opened on table 4"
    assert f["next"] != t5["next"], "the fork opens the same checkpoint as table 5"
    ok.append("enrolment, rotation with a revocation, commit and a new checkpoint change exactly what the spec says, and the fork is a second checkpoint on table 4")
    print("\n".join("ok: " + x for x in ok))


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, KeyError, ValueError, OSError) as e:
        sys.exit(f"FAIL: {type(e).__name__ if not isinstance(e, AssertionError) else 'check'}: {e}")
