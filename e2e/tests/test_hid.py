import os
import threading

import pytest
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import CAPABILITY, CtapHidDevice, open_connection

from harness.hid_frames import WrongSequenceNumbers, unallocated_channel
from harness.relying_party import ctap_error, register

RP = "example.com"
ERR = CtapError.ERR


def test_init_capabilities(linux_id):
    capabilities = linux_id.dev.capabilities
    assert capabilities & CAPABILITY.CBOR
    assert not capabilities & CAPABILITY.NMSG, "token must keep CTAPHID_MSG for U2F"


def test_two_clients_get_distinct_channels(linux_id):
    descriptor = linux_id.dev.descriptor
    second = CtapHidDevice(descriptor, open_connection(descriptor))
    try:
        assert second._channel_id != linux_id.dev._channel_id
        assert "FIDO_2_0" in Ctap2(second).get_info().versions
    finally:
        second.close()


def test_multi_frame_request(linux_id):
    # Ten 64-byte IDs give a request near 800 bytes: one init frame and many continuation frames.
    foreign_ids = [os.urandom(64) for _ in range(10)]
    register(linux_id.ctap2(), RP, exclude_ids=foreign_ids)


@pytest.mark.xfail(
    raises=AssertionError,
    reason="fidohid parsePackets() reads the sequence number of a continuation frame but never checks it",
)
def test_wrong_sequence_number_rejected(linux_id):
    ctap2 = linux_id.ctap2()
    foreign_ids = [os.urandom(64) for _ in range(10)]
    with WrongSequenceNumbers(linux_id.dev), ctap_error(ERR.INVALID_SEQ):
        register(ctap2, RP, exclude_ids=foreign_ids)


@pytest.mark.xfail(
    raises=AssertionError,
    reason="fidohid Run() allocates channel IDs but answers requests on any channel ID",
)
def test_unallocated_channel_rejected(linux_id):
    ctap2 = linux_id.ctap2()
    with unallocated_channel(linux_id.dev), ctap_error(ERR.INVALID_CHANNEL):
        ctap2.get_info()


@pytest.mark.xfail(
    raises=AssertionError,
    reason="fidohid Run() has no CTAPHID_CANCEL case: it answers with status 0x6D00 and the prompt stays open",
)
def test_cancel_stops_pending_request(linux_id):
    linux_id.pinentry("delay:2")
    ctap2 = linux_id.ctap2()
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()

    with ctap_error(ERR.KEEPALIVE_CANCEL):
        register(ctap2, RP, cancel=cancel)


@pytest.mark.xfail(
    raises=AssertionError,
    reason="CTAPHID_PING is mandatory (CTAP 2.1 11.2.9.1.2) but fidohid Run() answers it with status 0x6D00",
)
def test_ping_echo(linux_id):
    assert linux_id.dev.ping(b"linux-id e2e") == b"linux-id e2e"
