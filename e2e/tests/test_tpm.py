import os

import pytest
from fido2.ctap import CtapError

from harness import u2f
from harness.linux_id import BACKEND
from harness.relying_party import ctap_error, login, register, request_assertion

pytestmark = pytest.mark.skipif(BACKEND != "tpm", reason="needs E2E_BACKEND=tpm")

RP = "example.com"
SECOND_TPM = os.environ.get("E2E_TPM_DEVICE_ALT")


def test_ctap2_credential_survives_restart(linux_id):
    credential = register(linux_id.ctap2(), RP)
    linux_id.restart()
    login(linux_id.ctap2(), RP, credential)


def test_resident_credential_survives_restart(linux_id):
    credential = register(linux_id.ctap2(), RP, resident_key=True)
    linux_id.restart()
    login(linux_id.ctap2(), RP, credential, discoverable=True)


def test_u2f_key_handle_survives_restart(linux_id):
    registration = u2f.register(linux_id.ctap1())
    linux_id.restart()
    u2f.authenticate(linux_id.ctap1(), registration)


@pytest.mark.skipif(not SECOND_TPM, reason="needs a second TPM in E2E_TPM_DEVICE_ALT")
def test_key_handle_bound_to_tpm(linux_id):
    credential = register(linux_id.ctap2(), RP)

    linux_id.tpm_device = SECOND_TPM
    linux_id.restart()

    with ctap_error(CtapError.ERR.NO_CREDENTIALS):
        request_assertion(linux_id.ctap2(), RP, allow_ids=[credential.credential_id])
