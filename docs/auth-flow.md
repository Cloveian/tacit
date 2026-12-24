# Authentication flows

Diagrams for [design.md](design.md), at default settings. Where they disagree, design.md wins.

## Which factors open which key, and which sign admin changes

```mermaid
flowchart LR
    TPM["Device TPM / Android Keystore"]
    PIN["Device PIN"]
    TAP["Security key, tap credential"]
    KPIN["Security key, PIN credential"]
    PW["Password"]
    RK["Printed recovery key"]

    S1["Slot: device"]
    S2["Slot: device + PIN"]
    S3["Slot: device + key tap"]
    S7["Slot: device + key with PIN"]
    S4["Signers: password + key"]
    S5["Recovery secret: any 3 shares"]

    IDX(["Index key"])
    SES(["Session key"])
    UV(["UV key, per use"])
    VSEC(["Vault secret, per admin action"])
    ADM(["Admin approval: signed slot table"])

    TPM --> S1 & S2 & S3 & S7
    PIN --> S2
    TAP --> S3
    KPIN --> S4 & S5 & S7
    PW --> S4 & S5
    RK --> S5

    S1 --> IDX
    S2 --> IDX & SES & UV
    S3 --> IDX & SES
    S5 --> IDX & SES & UV & VSEC
    S7 --> UV & VSEC
    VSEC -.-> S4
    S4 -. "signs" .-> ADM
    S5 -. "factors sign" .-> ADM
```

## A request to `tacitd`

```mermaid
flowchart TD
    REQ["Request arrives over the socket, or from a browser through the virtual key"] --> KIND{"What does it need?"}

    KIND -- "List entries" --> IDXOPEN{"Index key open?"}
    IDXOPEN -- "No" --> DEV["Unseal with the device slot (the PIN, on a device without one)"] --> LIST["Return entries"]
    IDXOPEN -- "Yes" --> LIST

    KIND -- "TOTP, password, non-UV passkey" --> SESOPEN{"Session key open?"}
    SESOPEN -- "No" --> SESUNLOCK["Device PIN or security key tap, which is the consent too"] --> SERVE
    SESOPEN -- "Yes" --> CONSENT["Click or tap to consent; site shown comes from the request"]
    CONSENT --> SERVE["Serve; rate-limited and logged"]

    KIND -- "Silent check (up: false)" --> SILENT["Answer from the index, presence flag off, random bytes for a signature"]

    KIND -- "UV passkey, the browser asks for UV, or a new passkey" --> TD1{"Trusted display enrolled?"}
    TD1 -- "Yes" --> TDCONF1["Confirm the site on the trusted display"] --> FRESH
    TD1 -- "No" --> FRESH["Fresh non-weak factor: device PIN, key with its PIN, or watch PIN mode"]
    FRESH --> SIGNUV["Sign with UV set; rate-limited and logged"] --> WIPE["Wipe the UV key"]

    KIND -- "Export, bulk request, or admin change" --> TD2{"Trusted display enrolled?"}
    TD2 -- "Yes" --> TDCONF2["Confirm the actual change on the trusted display"] --> ADMF
    TD2 -- "No" --> ADMF["Password + security key with its PIN"]
    ADMF --> ADMSIGN["Key signs the change inside itself; password signer signs too"] --> ACT["Publish the signed slot table, or export"]

    LOCK["Device locks, suspends or hibernates"] --> DROP["Drop the session, signing and UV keys from memory"]
    TIMEOUT["5 min without use, or 1 h since unlock"] --> DROPS["Drop the session key and the signing key"]
```

## Enrolling a new device

```mermaid
flowchart TD
    START["Start enrolment on an existing device"] --> WINDOW["It accepts one request for a few minutes"]
    WINDOW --> KEYS["New device creates its slot keys and entry-signing key"]
    KEYS --> CAM{"Camera available?"}
    CAM -- "Existing device has one" --> QR1["It scans a QR code on the new device carrying its keys"] --> APPROVE
    CAM -- "Only the new device has one" --> QR2["It scans a QR code on the existing device with a one-time secret, and authenticates its request with it"] --> APPROVE
    CAM -- "Neither" --> COMMIT["New device sends a hash of its keys and a random value"]
    COMMIT --> REPLY["Existing device replies with its own random value"]
    REPLY --> REVEAL["New device reveals its keys and value"]
    REVEAL --> CODE{"Six-digit codes match on both screens?"}
    CODE -- "No" --> ABORT["Abort and warn of interference"]
    CODE -- "Yes" --> APPROVE["Approve on the existing device"]
    APPROVE --> UNLOCK["Fresh UV unlock, so index, session, UV keys and the vault secret are open"]
    UNLOCK --> SIGN["Password + security key with its PIN sign the new slot table, confirmed on the trusted display if there is one"]
    SIGN --> SEAL["Existing device seals the keys to the new device's slots"]
    SEAL --> DONE["New device syncs and is in use"]
```

## Recovery on a new device

```mermaid
flowchart TD
    START["New device creates its own keys"] --> PWK{"Password known?"}
    PWK -- "Yes" --> P1["Path 1: password + 2 portable factors"]
    PWK -- "No" --> P2["Path 2: any 3 portable factors"]
    P1 --> ADMIN["Three shares rebuild the recovery secret, which releases the keys"]
    P2 --> ADMIN
    ADMIN --> ENROL["Same factors sign a slot table adding the new device; it seals the keys to its slots"]
    ENROL --> REACH{"Any enrolled device reachable?"}
    REACH -- "Yes" --> COSIGN["It co-signs the slot table; provisional until then"] --> USE["Normal use"]
    REACH -- "No" --> SUSPEND["Suspend every other device and rotate all keys"]
    SUSPEND --> READMIT["Re-admit each device by name, last-seen time shown"] --> USE
```
