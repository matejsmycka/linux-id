"""CTAP1/U2F ceremonies as a browser runs them."""

import contextlib
import os
import struct
import time

from fido2.ctap1 import APDU, ApduError

from harness.relying_party import sha256

APP = sha256(b"https://example.com")
OTHER_APP = sha256(b"https://evil.example")
CLA_NOT_SUPPORTED = 0x6E00
INS_AUTHENTICATE = 0x02
CTRL_SIGN_WITHOUT_USER_PRESENCE = 0x08
USER_PRESENT = 0x01


def register(ctap1, app=APP):
    """Register a key and check the attestation signature. Return the registration data."""
    challenge = os.urandom(32)
    registration = wait_for_user(lambda: ctap1.register(challenge, app))
    registration.verify(app, challenge)
    return registration


def authenticate(ctap1, registration, app=APP):
    """Sign a new challenge with a registered key and verify the signature."""
    # The challenge must not change between retries: pinentry deduplicates prompts by challenge.
    challenge = os.urandom(32)
    signature = wait_for_user(lambda: ctap1.authenticate(challenge, app, registration.key_handle))
    signature.verify(app, challenge, registration.public_key)
    return signature


def wait_for_user(request, timeout=5.0):
    """Send request again while the token replies 0x6985 (user presence pending), as a browser does."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return request()
        except ApduError as e:
            if e.code != APDU.USE_NOT_SATISFIED or time.monotonic() > deadline:
                raise
            time.sleep(0.1)


@contextlib.contextmanager
def apdu_error(expected):
    """Expect the block to fail with the U2F status word expected."""
    try:
        yield
    except ApduError as error:
        assert error.code == expected
    else:
        raise AssertionError(f"the request succeeded, expected U2F status 0x{expected:04X}")


def split_reply(reply):
    """Split a raw U2F reply into its data and its 16-bit status word."""
    (status,) = struct.unpack(">H", reply[-2:])
    return reply[:-2], status


def authenticate_apdu(ctrl, key_handle, challenge, app=APP):
    """Build a raw extended-length authenticate APDU, for control bytes that python-fido2 cannot send."""
    data = challenge + app + bytes([len(key_handle)]) + key_handle
    header = struct.pack(">BBBBBH", 0, INS_AUTHENTICATE, ctrl, 0, 0, len(data))
    return header + data + b"\0\0"
