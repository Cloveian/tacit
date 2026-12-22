# step 1 prototype: a virtual FIDO2 security key on /dev/uhid, to see whether browsers on Linux take it like a real one
# throwaway. user presence is granted on the spot (printed), credentials live in memory, attestation is "none"
# --uv reports built-in user verification and sets the UV flag when asked, without verifying anything
# --uv-skip reports it too but leaves the flag off when asked. --uv-unset reports it as not set up (uv: false)
# --junk-silent answers a silent check (up: false) with random bytes for a signature, like tacitd for a passkey that isn't open
import hashlib, os, struct, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor

UHID_DESTROY, UHID_START, UHID_STOP, UHID_OPEN, UHID_CLOSE, UHID_OUTPUT = 1, 2, 3, 4, 5, 6
UHID_CREATE2, UHID_INPUT2 = 11, 12
EVENT = 4380  # sizeof(struct uhid_event)

# FIDO usage page 0xF1D0, 64-byte in and out reports, no report IDs. fido_id in udev reads this and tags the node for uaccess
DESCRIPTOR = bytes.fromhex(
    "06d0f1 0901 a101"
    " 0920 1500 26ff00 7508 9540 8102"
    " 0921 1500 26ff00 7508 9540 9102"
    " c0".replace(" ", ""))

AAGUID = bytes(16)
CAP_WINK, CAP_CBOR, CAP_NMSG = 0x01, 0x04, 0x08
creds = {}  # credential id -> (rp id, private key, user)
counter = 0
pending = []  # (credential id, rp id, cdh, flags) left for GetNextAssertion
UV, SKIP, UNSET, JUNK = ("--" + a in sys.argv[1:] for a in ("uv", "uv-skip", "uv-unset", "junk-silent"))


def log(*a):
    print(*a, flush=True)


def create(fd):
    ev = struct.pack("<I128s64s64sHHIIII", UHID_CREATE2, b"Tacit virtual key (prototype)", b"", b"tacit-proto",
                     len(DESCRIPTOR), 0x03, 0x1209, 0x7ac1, 1, 0)
    os.write(fd, (ev + DESCRIPTOR).ljust(EVENT, b"\0"))


def send_report(fd, data):
    os.write(fd, struct.pack("<IH", UHID_INPUT2, len(data)).ljust(6, b"\0") + data.ljust(4096, b"\0") + bytes(EVENT - 6 - 4096))


def reply(fd, cid, cmd, payload):
    first = cid + bytes([cmd | 0x80]) + struct.pack(">H", len(payload)) + payload[:57]
    send_report(fd, first.ljust(64, b"\0"))
    rest, seq = payload[57:], 0
    while rest:
        send_report(fd, (cid + bytes([seq]) + rest[:59]).ljust(64, b"\0"))
        rest, seq = rest[59:], seq + 1


def cose(pub):
    n = pub.public_numbers()
    return cbor.encode({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})


def get_info():
    opts = {"rk": True, "up": True, "plat": False}
    if UV or SKIP:
        opts["uv"] = True
    elif UNSET:
        opts["uv"] = False
    return {1: ["FIDO_2_0"], 3: AAGUID, 4: opts, 5: 1200, 9: ["usb"],
            10: [{"type": "public-key", "alg": -7}]}


def uv_flag(opts):
    if UV and opts.get("uv"):
        log("  UV flag set without verifying anything (prototype)")
        return 0x04
    if opts.get("uv"):
        log("  UV asked for, answered without it")
    return 0


def make_credential(p):
    global counter
    rp, user, opts = p[2], p[3], p.get(7, {})
    if not any(c.get("alg") == -7 for c in p[4]):
        return 0x26, None  # CTAP2_ERR_UNSUPPORTED_ALGORITHM
    if 8 in p and len(p[8]) == 0:
        return 0x35, None  # an empty pinAuth probe: PIN_NOT_SET, as a key with no PIN answers. Chromium's .dummy request didn't come this way here
    for c in p.get(5, []):
        if c["id"] in creds:
            log("  excluded credential already here")
            return 0x19, None  # CREDENTIAL_EXCLUDED
    log(f"  user presence granted: make a credential for {rp['id']} / {user.get('name')}")
    key = ec.generate_private_key(ec.SECP256R1())
    cid = os.urandom(32)
    creds[cid] = (rp["id"], key, user if opts.get("rk") else None)
    counter += 1
    att = AAGUID + struct.pack(">H", len(cid)) + cid + cose(key.public_key())
    auth = hashlib.sha256(rp["id"].encode()).digest() + bytes([0x41 | uv_flag(opts)]) + struct.pack(">I", counter) + att
    return 0, {1: "none", 2: auth, 3: {}}


def assertion(cid, rp_id, cdh, flags, with_user):
    _, key, user = creds[cid]
    auth = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", counter)
    if JUNK and not flags & 0x01:
        log("  silent check answered with a junk signature")
        sig = os.urandom(72)  # longest DER P-256 signature
    else:
        sig = key.sign(auth + cdh, ec.ECDSA(hashes.SHA256()))
    out = {1: {"type": "public-key", "id": cid}, 2: auth, 3: sig}
    if user and with_user:
        out[4] = user
    return out


def get_assertion(p):
    global counter
    rp_id, cdh, opts = p[1], p[2], p.get(5, {})
    if 6 in p and len(p[6]) == 0:
        return 0x35, None
    allow = [c["id"] for c in p.get(3, [])]
    found = [c for c in (allow or reversed(creds)) if c in creds and creds[c][0] == rp_id and (allow or creds[c][2])]
    if not found:
        return 0x2E, None  # NO_CREDENTIALS
    up = opts.get("up", True)
    cid = found[0]
    if up:
        log(f"  user presence granted: sign in to {rp_id}")
        counter += 1
    else:
        log(f"  silent check (up=false) for {rp_id}")
    flags = (0x01 if up else 0) | uv_flag(opts)
    # the rest are for the browser's account picker, empty allow list only
    pending[:] = [] if allow else [(c, rp_id, cdh, flags) for c in found[1:]]
    out = assertion(cid, rp_id, cdh, flags, not allow)
    if pending:
        out[5] = len(found)
    return 0, out


def get_next_assertion(_):
    if not pending:
        return 0x30, None  # NOT_ALLOWED
    log("  next credential, under the same touch")
    return 0, assertion(*pending.pop(0), True)


CTAP = {0x04: lambda p: (0, get_info()), 0x01: make_credential, 0x02: get_assertion, 0x08: get_next_assertion}
NAMES = {0x01: "MakeCredential", 0x02: "GetAssertion", 0x04: "GetInfo", 0x06: "ClientPIN", 0x07: "Reset", 0x08: "GetNextAssertion", 0x0B: "Selection"}


def cbor_cmd(data):
    cmd, body = data[0], data[1:]
    log(f"ctap2 {NAMES.get(cmd, hex(cmd))}")
    if cmd not in CTAP:
        return bytes([0x01])  # INVALID_COMMAND
    status, out = CTAP[cmd](cbor.decode(body) if body else {})
    return bytes([status]) + (cbor.encode(out) if out is not None else b"")


def main():
    fd = os.open("/dev/uhid", os.O_RDWR)
    create(fd)
    log("virtual key created, waiting for a browser")
    msgs = {}  # cid -> [cmd, total, data, seq]
    try:
        while True:
            ev = os.read(fd, EVENT)
            kind = struct.unpack_from("<I", ev)[0]
            if kind != UHID_OUTPUT:
                log({UHID_START: "start", UHID_STOP: "stop", UHID_OPEN: "a program opened the key",
                     UHID_CLOSE: "closed"}.get(kind, f"event {kind}"))
                continue
            size = struct.unpack_from("<H", ev, 4 + 4096)[0]
            rep = ev[4:4 + size]
            if size == 65:
                rep = rep[1:]  # report number 0 in front
            cid, b = rep[:4], rep[4]
            if b & 0x80:
                msgs[cid] = [b & 0x7f, struct.unpack(">H", rep[5:7])[0], rep[7:64], 0]
            elif cid in msgs and b == msgs[cid][3]:
                msgs[cid][2] += rep[5:64]
                msgs[cid][3] += 1
            else:
                continue
            cmd, total, data, _ = msgs[cid]
            if len(data) < total:
                continue
            del msgs[cid]
            data = data[:total]
            if cmd == 0x06:  # INIT
                new = cid if cid != b"\xff\xff\xff\xff" else os.urandom(4)
                reply(fd, cid, 0x06, data[:8] + new + bytes([2, 0, 1, 0, CAP_WINK | CAP_CBOR | CAP_NMSG]))
            elif cmd == 0x01:  # PING
                reply(fd, cid, 0x01, data)
            elif cmd == 0x08:  # WINK
                log("wink")
                reply(fd, cid, 0x08, b"")
            elif cmd == 0x10:  # CBOR
                reply(fd, cid, 0x10, cbor_cmd(data))
            elif cmd == 0x11:  # CANCEL, nothing waits here so there's nothing to cancel
                pass
            else:
                log(f"ctaphid {hex(cmd)} not supported")
                reply(fd, cid, 0x3f, bytes([0x01]))
    except KeyboardInterrupt:
        pass
    finally:
        os.write(fd, struct.pack("<I", UHID_DESTROY).ljust(EVENT, b"\0"))


if __name__ == "__main__":
    main()
