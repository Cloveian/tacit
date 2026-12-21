# drives the virtual key the way a browser's CTAP2 layer does: GetInfo, MakeCredential (resident), GetAssertion with and without an allow list, then checks the signatures
import hashlib, os
from fido2.hid import CtapHidDevice
from fido2.ctap2 import Ctap2
from fido2.cose import CoseKey

dev = next(d for d in CtapHidDevice.list_devices() if d.descriptor.vid == 0x1209 and d.descriptor.pid == 0x7ac1)
ctap = Ctap2(dev)
print("versions", ctap.info.versions, "options", ctap.info.options)

cdh = hashlib.sha256(b"client data 1").digest()
att = ctap.make_credential(cdh, {"id": "example.org", "name": "Example"}, {"id": os.urandom(16), "name": "alice"},
                           [{"type": "public-key", "alg": -7}], options={"rk": True})
cred = att.auth_data.credential_data
print("made", att.fmt, "credential", cred.credential_id.hex()[:16], "flags", hex(att.auth_data.flags))
pub = CoseKey.parse(cred.public_key)

for allow in ([{"type": "public-key", "id": cred.credential_id}], None):
    cdh = hashlib.sha256(os.urandom(8)).digest()
    a = ctap.get_assertion("example.org", cdh, allow)
    pub.verify(bytes(a.auth_data) + cdh, a.signature)
    print("assertion", "with allow list" if allow else f"discoverable (user {a.user['name']})", "counter", a.auth_data.counter, "signature ok")

try:
    ctap.get_assertion("other.example", hashlib.sha256(b"x").digest())
except Exception as e:
    print("other rp:", e)
