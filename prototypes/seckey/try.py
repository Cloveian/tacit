# step 1 prototype: the design's two credentials per security key, over raw CTAP2 on Linux (what tacitd would send)
# makes two non-discoverable credentials, so nothing is stored on the key. asks for the PIN once and stops at a wrong one
import base64, getpass, hashlib, json, os, sys
from fido2.hid import CtapHidDevice
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2, ClientPin
from fido2.cose import CoseKey

RP = "tacit.prototype"
SALT = hashlib.sha256(b"tacit prototype salt").digest()
P = ClientPin.PERMISSION

# the virtual key from prototypes/uhid isn't a real one
devs = [d for d in CtapHidDevice.list_devices() if (d.descriptor.vid, d.descriptor.pid) != (0x1209, 0x7AC1)]
if not devs:
    sys.exit("no security key found, plug one in")
dev = devs[0]
ctap = Ctap2(dev)
info = ctap.info
print("key", dev.descriptor.product_name, "| versions", info.versions)
print("extensions", info.extensions)
print("options", info.options, "| pin/uv protocols", info.pin_uv_protocols)
for want in ("hmac-secret", "credProtect"):
    if want not in info.extensions:
        sys.exit(f"the key doesn't do {want}, which the design needs")
if not info.options.get("clientPin"):
    sys.exit("the key has no PIN set. the design needs one (set it with your key's own tool, or fido2-token -S), then run this again")

pin = ClientPin(ctap)
left, _ = pin.get_pin_retries()
print(f"PIN tries left: {left} (8 wrong in a row block the key until a reset, which wipes it)")
typed = getpass.getpass("PIN: ")


def token(perm):
    # a CTAP 2.1 token loses its permissions once used
    try:
        return pin.get_pin_token(typed, perm, RP)
    except CtapError as e:
        sys.exit(f"PIN refused ({e.code.name}), {pin.get_pin_retries()[0]} tries left. stopping")


def make(level, alg):
    cdh = os.urandom(32)
    print(f"touch the key: make a credential with credProtect {level}, alg {alg}")
    t = token(P.MAKE_CREDENTIAL)
    att = ctap.make_credential(cdh, {"id": RP, "name": "Tacit prototype"}, {"id": b"tacit-proto", "name": "tacit prototype"},
                               [{"type": "public-key", "alg": alg}],
                               extensions={"credProtect": level, "hmac-secret": True}, options={"rk": False},
                               pin_uv_param=pin.protocol.authenticate(t, cdh), pin_uv_protocol=pin.protocol.VERSION)
    ad = att.auth_data
    print("  made, extensions back:", ad.extensions, "alg", CoseKey.parse(ad.credential_data.public_key).ALGORITHM)
    return ad.credential_data


def assertion(cred, uv, cdh=None, say=""):
    cdh = cdh or os.urandom(32)
    print(f"touch the key: {say}")
    ka, shared = pin._get_shared_secret()
    enc = pin.protocol.encrypt(shared, SALT)
    ext = {"hmac-secret": {1: ka, 2: enc, 3: pin.protocol.authenticate(shared, enc), 4: pin.protocol.VERSION}}
    extra = {}
    if uv:
        extra = {"pin_uv_param": pin.protocol.authenticate(token(P.GET_ASSERTION), cdh), "pin_uv_protocol": pin.protocol.VERSION}
    a = ctap.get_assertion(RP, cdh, [{"type": "public-key", "id": cred.credential_id}], extensions=ext, **extra)
    CoseKey.parse(cred.public_key).verify(bytes(a.auth_data) + cdh, a.signature)
    out = pin.protocol.decrypt(shared, a.auth_data.extensions["hmac-secret"])
    print(f"  signature ok, flags {a.auth_data.flags:#04x} (UP 0x01, UV 0x04), output {out.hex()[:16]}...")
    return a, out


# the spec allows ES256 and EdDSA, so the two credentials try one each
daily = make(1, -7)
admin = make(3, -8)

d1 = assertion(daily, False, say="daily credential, no PIN")[1]
d2 = assertion(daily, False, say="daily credential, no PIN, again")[1]
d3 = assertion(daily, True, say="daily credential, with the PIN")[1]
print("daily: same output twice without the PIN:", d1 == d2, "| a different one with it:", d1 != d3)

try:
    assertion(admin, False, say="PIN-only credential without the PIN (should be refused, maybe without a touch)")
    print("  NOT refused: credProtect 3 didn't hold")
except CtapError as e:
    print("  refused:", e.code.name)

# a table signature as spec part 2 has it: the key signs SHA-256(cd), cd is webauthn.get with the table hash as its challenge
table = hashlib.sha256(b"a slot table").digest()
cd = json.dumps({"type": "webauthn.get", "challenge": base64.urlsafe_b64encode(table).rstrip(b"=").decode(),
                 "origin": "tacit://prototype"}, separators=(",", ":")).encode()
a, u = assertion(admin, True, cdh=hashlib.sha256(cd).digest(), say="PIN-only credential with the PIN, signing a slot-table hash")
ad = a.auth_data
got = json.loads(cd)
checks = {
    "rpIdHash is SHA-256(rp)": ad.rp_id_hash == hashlib.sha256(RP.encode()).digest(),
    "UP and UV set": ad.flags & 0x05 == 0x05,
    "cd is webauthn.get over the table hash": got["type"] == "webauthn.get"
    and base64.urlsafe_b64decode(got["challenge"] + "==") == table,
    # assertion() verified it with the cdh it sent, SHA-256(cd), and would have raised otherwise
    "signature over ad || SHA-256(cd)": True,
}
for what, ok in checks.items():
    print(f"  {'ok' if ok else 'FAILED'}: {what}")
print("factor output differs from the daily one:", u != d3)
