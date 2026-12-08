"""CTAP2 (passkey) ceremonies as a relying party runs them, with the checks a relying party does."""

import contextlib
import hashlib
import os

from fido2.ctap import CtapError
from fido2.webauthn import AuthenticatorData

ES256 = {"type": "public-key", "alg": -7}
EDDSA = {"type": "public-key", "alg": -8}


def sha256(data):
    return hashlib.sha256(data).digest()


def random_user(name="alice"):
    return {"id": os.urandom(16), "name": name, "displayName": name.title()}


def register(
    ctap2,
    rp_id,
    *,
    resident_key=False,
    exclude_ids=(),
    uv=None,
    algorithms=(ES256,),
    user=None,
    client_data_hash=None,
    on_keepalive=None,
    cancel=None,
):
    """Create a credential and check the reply. Return the attested credential data.

    cancel is a threading.Event. When it is set, the client sends CTAPHID_CANCEL.
    """
    attestation = ctap2.make_credential(
        client_data_hash or os.urandom(32),
        {"id": rp_id, "name": rp_id},
        user or random_user(),
        list(algorithms),
        exclude_list=_descriptors(exclude_ids),
        options=_options(resident_key=resident_key, uv=uv),
        on_keepalive=on_keepalive,
        event=cancel,
    )
    return check_attestation(attestation, rp_id)


def login(ctap2, rp_id, credential, *, discoverable=False):
    """Get an assertion for credential and verify it.

    With discoverable=True, send no allow list, so the token must find the credential itself.
    """
    allow_ids = () if discoverable else (credential.credential_id,)
    client_data_hash = os.urandom(32)
    assertion = request_assertion(ctap2, rp_id, allow_ids=allow_ids, client_data_hash=client_data_hash)
    check_assertion(assertion, credential, rp_id, client_data_hash)
    return assertion


def request_assertion(ctap2, rp_id, *, allow_ids=(), uv=None, client_data_hash=None):
    """Send GetAssertion without checks. Use this when the request must fail."""
    return ctap2.get_assertion(
        rp_id,
        client_data_hash or os.urandom(32),
        allow_list=_descriptors(allow_ids),
        options=_options(uv=uv),
    )


def sign_counter(assertion):
    return AuthenticatorData(assertion.auth_data).counter


@contextlib.contextmanager
def ctap_error(expected):
    """Expect the block to fail with the CTAP2 status code expected."""
    try:
        yield
    except CtapError as error:
        assert error.code == expected
    else:
        raise AssertionError(f"the request succeeded, expected CTAP2 error {expected!r}")


def check_attestation(attestation, rp_id):
    assert attestation.fmt == "none"
    assert attestation.att_stmt == {}
    auth_data = attestation.auth_data
    assert auth_data.rp_id_hash == sha256(rp_id.encode())
    assert auth_data.is_user_present()
    assert auth_data.is_attested()
    assert not auth_data.is_user_verified(), "pinentry gives presence only, UV flag must stay clear"
    credential = auth_data.credential_data
    assert credential.aaguid == bytes(16)
    assert credential.public_key[3] == ES256["alg"]
    return credential


def check_assertion(assertion, credential, rp_id, client_data_hash):
    # Check the credential ID first: a wrong credential also fails the signature check, with a less clear error.
    assert assertion.credential["id"] == credential.credential_id, "the token signed with a different credential"
    assertion.verify(client_data_hash, credential.public_key)
    auth_data = AuthenticatorData(assertion.auth_data)
    assert auth_data.rp_id_hash == sha256(rp_id.encode())
    assert auth_data.is_user_present()
    assert not auth_data.is_user_verified()


def _descriptors(cred_ids):
    if not cred_ids:
        return None
    return [{"type": "public-key", "id": cred_id} for cred_id in cred_ids]


def _options(*, resident_key=False, uv=None):
    options = {}
    if resident_key:
        options["rk"] = True
    if uv is not None:
        options["uv"] = uv
    return options or None
