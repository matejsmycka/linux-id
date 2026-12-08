import json
import os
import time

import pytest
from fido2.ctap import CtapError
from fido2.hid import CTAPHID, STATUS

from harness.hid_frames import KeepaliveFrameCounter, call_with_timeout
from harness.linux_id import BACKEND, UV_CACHE_TTL
from harness.relying_party import (
    EDDSA,
    ctap_error,
    login,
    random_user,
    register,
    request_assertion,
    sign_counter,
)

RP = "example.com"
ERR = CtapError.ERR
CMD_CREDENTIAL_MANAGEMENT = 0x0A  # a valid CTAP2 command that linux-id does not implement


def test_get_info(linux_id):
    info = linux_id.ctap2().get_info()
    assert "FIDO_2_0" in info.versions
    assert "U2F_V2" in info.versions
    assert info.aaguid == bytes(16)
    assert info.options["rk"] is True
    assert info.options["up"] is True
    assert info.options["uv"] is False, "pinentry is presence only"
    assert info.max_msg_size == 1200


def test_register_then_login(linux_id):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, RP)
    assertion = login(ctap2, RP, credential)
    assert assertion.user is None, "non-resident login must not return a user entity"


def test_sign_counter_does_not_go_back(linux_id):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, RP)

    counters = [sign_counter(login(ctap2, RP, credential)) for _ in range(3)]

    assert counters == sorted(counters)
    if BACKEND == "memory":
        assert len(set(counters)) == len(counters), f"memory counter must increase: {counters}"


def test_resident_key_discoverable(linux_id):
    ctap2 = linux_id.ctap2()
    bob = random_user("bob")
    credential = register(ctap2, RP, resident_key=True, user=bob)
    assert len(json.loads(linux_id.creds_file.read_text())) == 1

    assertion = login(ctap2, RP, credential, discoverable=True)

    assert assertion.user["id"] == bob["id"]
    assert assertion.user["name"] == "bob"


def test_two_passkeys_same_site_login_with_allow_list(linux_id):
    ctap2 = linux_id.ctap2()
    alice = register(ctap2, RP, resident_key=True, user=random_user("alice"))
    bob = register(ctap2, RP, resident_key=True, user=random_user("bob"))
    assert len(json.loads(linux_id.creds_file.read_text())) == 2

    login(ctap2, RP, alice)
    login(ctap2, RP, bob)


@pytest.mark.xfail(
    raises=AssertionError,
    reason="handleGetAssertion uses creds[0] only: no numberOfCredentials, no GetNextAssertion, oldest passkey first",
)
def test_two_passkeys_same_site_both_discoverable(linux_id):
    ctap2 = linux_id.ctap2()
    register(ctap2, RP, resident_key=True, user=random_user("alice"))
    bob = register(ctap2, RP, resident_key=True, user=random_user("bob"))

    # CTAP2: the most recently created credential comes first, with the total count.
    assertion = login(ctap2, RP, bob, discoverable=True)

    assert assertion.number_of_credentials == 2


@pytest.mark.xfail(
    raises=AssertionError,
    reason="CredStore.Save replaces by credential ID only, so a second passkey for the same user is added",
)
def test_new_passkey_for_same_user_replaces_old_one(linux_id):
    ctap2 = linux_id.ctap2()
    bob = random_user("bob")
    register(ctap2, RP, resident_key=True, user=bob)
    newest = register(ctap2, RP, resident_key=True, user=bob)

    assert len(json.loads(linux_id.creds_file.read_text())) == 1
    login(ctap2, RP, newest, discoverable=True)


def test_resident_key_scoped_to_rp(linux_id):
    ctap2 = linux_id.ctap2()
    register(ctap2, RP, resident_key=True)
    with ctap_error(ERR.NO_CREDENTIALS):
        request_assertion(ctap2, "other.example")


def test_exclude_list_rejects_existing_credential(linux_id):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, RP)
    with ctap_error(ERR.CREDENTIAL_EXCLUDED):
        register(ctap2, RP, exclude_ids=[credential.credential_id])


def test_exclude_list_ignores_foreign_credential(linux_id):
    register(linux_id.ctap2(), RP, exclude_ids=[os.urandom(64)])


def test_credential_bound_to_rp(linux_id):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, RP)
    with ctap_error(ERR.NO_CREDENTIALS):
        request_assertion(ctap2, "evil.example", allow_ids=[credential.credential_id])


def test_foreign_allow_list_rejected(linux_id):
    with ctap_error(ERR.NO_CREDENTIALS):
        request_assertion(linux_id.ctap2(), RP, allow_ids=[os.urandom(64)])
    assert linux_id.confirm_count() == 0, "unknown credential must not prompt the user"


def test_unsupported_algorithm(linux_id):
    with ctap_error(ERR.UNSUPPORTED_ALGORITHM):
        register(linux_id.ctap2(), RP, algorithms=[EDDSA])


def test_uv_required_rejected_by_presence_only_verifier(linux_id):
    with ctap_error(ERR.INVALID_OPTION):
        register(linux_id.ctap2(), RP, uv=True)
    assert linux_id.confirm_count() == 0


def test_unsupported_ctap2_command(linux_id):
    with ctap_error(ERR.NOT_ALLOWED):
        linux_id.ctap2().send_cbor(CMD_CREDENTIAL_MANAGEMENT)


@pytest.mark.parametrize(
    "request_bytes",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"\x01\xff", id="make-credential-bad-cbor"),
        pytest.param(b"\x02\xff", id="get-assertion-bad-cbor"),
    ],
)
def test_malformed_cbor_rejected(linux_id, request_bytes):
    reply = call_with_timeout(linux_id.dev, CTAPHID.CBOR, request_bytes, timeout=2)
    assert reply == bytes([ERR.INVALID_CBOR])
    assert linux_id.confirm_count() == 0


def test_register_rejects_short_client_data_hash(linux_id):
    with ctap_error(ERR.INVALID_CBOR):
        register(linux_id.ctap2(), RP, client_data_hash=os.urandom(16))
    assert linux_id.confirm_count() == 0


def test_login_rejects_short_client_data_hash(linux_id):
    with ctap_error(ERR.INVALID_CBOR):
        request_assertion(linux_id.ctap2(), RP, client_data_hash=os.urandom(16))
    assert linux_id.confirm_count() == 0


def test_register_user_cancel(linux_id):
    linux_id.pinentry("cancel")
    with ctap_error(ERR.OPERATION_DENIED):
        register(linux_id.ctap2(), RP)


def test_login_user_cancel(linux_id):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, RP)

    time.sleep(UV_CACHE_TTL + 0.5)
    linux_id.pinentry("cancel")

    with ctap_error(ERR.OPERATION_DENIED):
        login(ctap2, RP, credential)


def test_uv_cache_skips_second_prompt(linux_id):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, RP)
    login(ctap2, RP, credential)
    assert linux_id.confirm_count() == 1


def test_keepalive_during_slow_confirm(linux_id):
    linux_id.pinentry("delay:2")
    ctap2 = linux_id.ctap2()
    statuses = []

    with KeepaliveFrameCounter(linux_id.dev) as frames:
        register(ctap2, RP, on_keepalive=statuses.append)

    assert statuses == [STATUS.PROCESSING]
    # main.go sends one keepalive every 100 ms. Allow for scheduler jitter.
    assert frames.count >= 5, f"got {frames.count} keepalive frames in 2 s"


# Request shapes from the TestRealWorld_* unit tests, replayed through the real HID stack.
@pytest.mark.parametrize(
    "rp_id,discoverable",
    [
        pytest.param("github.com", False, id="github-login-no-options"),
        pytest.param("webauthn.io", True, id="webauthn-io-discoverable"),
    ],
)
def test_real_world_login(linux_id, rp_id, discoverable):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, rp_id, resident_key=discoverable)
    login(ctap2, rp_id, credential, discoverable=discoverable)


# With --auth pinentry, a login that requires UV must fail before a prompt.
@pytest.mark.parametrize(
    "rp_id,discoverable",
    [
        pytest.param("google.com", True, id="google-uv-required"),
        pytest.param("login.microsoft.com", False, id="microsoft-strict-uv"),
    ],
)
def test_real_world_uv_login_rejected(linux_id, rp_id, discoverable):
    ctap2 = linux_id.ctap2()
    credential = register(ctap2, rp_id, resident_key=discoverable)
    allow_ids = [] if discoverable else [credential.credential_id]
    with ctap_error(ERR.INVALID_OPTION):
        request_assertion(ctap2, rp_id, allow_ids=allow_ids, uv=True)
    assert linux_id.confirm_count() == 1, "only the register step may prompt"
