# End-to-end tests

The scripts drive a throwaway linux-id over the real uhid transport with
[python-fido2](https://github.com/Yubico/python-fido2). They never touch a
running linux-id service or its credential store.

    python3 -m venv e2e/.venv
    e2e/.venv/bin/pip install -r e2e/requirements.txt
    go build -tags e2etest -o /tmp/linux-id-e2e .
    e2e/run.sh /tmp/linux-id-e2e "cd e2e && .venv/bin/python test_resident.py"

Extra daemon flags go in `LINUXID_FLAGS`.

`run.sh` starts `--backend memory --auth e2e-approve` with a temporary
credential store, finds the hidraw node that instance created, exports it as
`DEV` and holds a lock so concurrent runs never see each other's devices.
Scripts open the device only through `fidodev.device()`.

| Script | Covers |
| --- | --- |
| `test_resident.py` | transport (PING, WINK), GetInfo, several resident credentials per RP with getNextAssertion, silent `up=false` probes, error codes |
| `test_reset.py` | authenticatorReset retires every credential; refused after the 10 s window. Needs a fresh instance |
| `test_pinuv.py` | pinUvAuthToken via built-in UV (protocols 1 and 2), RP binding, the select probe |
| `test_clientpin.py approve` | setPIN, changePIN, PIN tokens, retries and blocking, PUAT_REQUIRED |
| `test_clientpin.py deny` | with `LINUXID_FLAGS="--auth e2e-deny"`: fingerprint no-match falls back to the PIN |
| `test_clientpin.py unavailable` | with `LINUXID_FLAGS="--auth e2e-unavailable"`: unusable sensor falls back to the PIN |
| `test_credmgmt.py` | credential management (enumerate, update, delete, revocation) and the `linux-id creds` CLI; set `BIN=<binary>` |
| `test_extensions.py` | hmac-secret (both protocols, one and two salts), WebAuthn PRF through hmac-secret-mc, credProtect levels |
| `test_ssh.sh` | OpenSSH resident `ecdsa-sk` keys with verify-required, signing, `ssh-keygen -K`; needs `bwrap`. Run as `run.sh <bin> e2e/test_ssh.sh` |
