import os

import pytest
from fido2.ctap1 import APDU, SignatureData
from fido2.hid import CTAPHID

from harness import u2f
from harness.hid_frames import call_with_timeout


def test_version(linux_id):
    assert linux_id.ctap1().get_version() == "U2F_V2"


def test_register_then_authenticate(linux_id):
    ctap1 = linux_id.ctap1()
    registration = u2f.register(ctap1)
    assert len(registration.key_handle) <= 255

    signature = u2f.authenticate(ctap1, registration)

    assert signature.user_presence & u2f.USER_PRESENT
    assert linux_id.confirm_count() == 2, "one prompt for register, one for authenticate, retries must not add more"


def test_sign_without_user_presence(linux_id):
    ctap1 = linux_id.ctap1()
    registration = u2f.register(ctap1)
    challenge = os.urandom(32)
    apdu = u2f.authenticate_apdu(u2f.CTRL_SIGN_WITHOUT_USER_PRESENCE, registration.key_handle, challenge)

    reply = call_with_timeout(linux_id.dev, CTAPHID.MSG, apdu, timeout=2)

    assert reply is not None, "token sent no reply within 2 s"
    data, status = u2f.split_reply(reply)
    assert status == APDU.OK
    signature = SignatureData(data)
    signature.verify(u2f.APP, challenge, registration.public_key)
    assert not signature.user_presence & u2f.USER_PRESENT, "no prompt was shown, so the UP flag must stay clear"
    assert linux_id.confirm_count() == 1, "only the register step may prompt"


def test_check_only_known_handle(linux_id):
    ctap1 = linux_id.ctap1()
    registration = u2f.register(ctap1)
    # U2F spec: 0x6985 on check-only means "key handle is valid".
    with u2f.apdu_error(APDU.USE_NOT_SATISFIED):
        ctap1.authenticate(os.urandom(32), u2f.APP, registration.key_handle, check_only=True)


def test_check_only_unknown_handle(linux_id):
    with u2f.apdu_error(APDU.WRONG_DATA):
        linux_id.ctap1().authenticate(os.urandom(32), u2f.APP, os.urandom(64), check_only=True)


def test_key_handle_bound_to_app(linux_id):
    ctap1 = linux_id.ctap1()
    registration = u2f.register(ctap1)
    with u2f.apdu_error(APDU.WRONG_DATA):
        u2f.authenticate(ctap1, registration, app=u2f.OTHER_APP)
    assert linux_id.confirm_count() == 1, "only the register step may prompt"


def test_register_user_cancel(linux_id):
    linux_id.pinentry("cancel")
    with u2f.apdu_error(APDU.WRONG_DATA):
        u2f.register(linux_id.ctap1())


def test_authenticate_user_cancel(linux_id):
    ctap1 = linux_id.ctap1()
    registration = u2f.register(ctap1)
    linux_id.pinentry("cancel")
    with u2f.apdu_error(APDU.WRONG_DATA):
        u2f.authenticate(ctap1, registration)


def test_unknown_instruction(linux_id):
    # Browsers use this reply to detect token features (main.go).
    with u2f.apdu_error(u2f.CLA_NOT_SUPPORTED):
        linux_id.ctap1().send_apdu(ins=0x55)


@pytest.mark.xfail(
    raises=AssertionError,
    reason="fidoauth.DecodeAuthenticatorRequest rejects the ctrl byte; main.go run() logs evt.Error and sends no reply",
)
def test_unknown_authenticate_ctrl_gets_reply(linux_id):
    apdu = u2f.authenticate_apdu(ctrl=0x05, key_handle=os.urandom(16), challenge=os.urandom(32))

    reply = call_with_timeout(linux_id.dev, CTAPHID.MSG, apdu, timeout=2)

    assert reply is not None, "token sent no reply within 2 s"
    _, status = u2f.split_reply(reply)
    assert status == APDU.WRONG_DATA
