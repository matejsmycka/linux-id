"""CTAPHID access below the python-fido2 API."""

import contextlib
import threading

from fido2.hid import CTAPHID

# A CTAPHID frame starts with a 4-byte channel ID. The next byte is the command
# (bit 7 set, init frame) or the sequence number (bit 7 clear, continuation frame).
TYPE_BYTE = 4
INIT_FRAME = 0x80
KEEPALIVE_INIT = INIT_FRAME | CTAPHID.KEEPALIVE
UNALLOCATED_CHANNEL = 0x7FFFFFF0  # linux-id allocates channel IDs upward from 1


class ConnectionWrapper:
    """Sit between a python-fido2 device and its hidraw connection while a with block runs."""

    def __init__(self, dev):
        self.dev = dev
        self.inner = dev._connection

    def __enter__(self):
        self.dev._connection = self
        return self

    def __exit__(self, *exc):
        self.dev._connection = self.inner

    def __getattr__(self, name):
        return getattr(self.inner, name)


class KeepaliveFrameCounter(ConnectionWrapper):
    """Count raw CTAPHID_KEEPALIVE frames on a device.

    python-fido2 calls on_keepalive only when the status changes, so the
    callback cannot count frames.
    """

    def __init__(self, dev):
        super().__init__(dev)
        self.count = 0

    def read_packet(self):
        packet = self.inner.read_packet()
        if len(packet) > TYPE_BYTE and packet[TYPE_BYTE] == KEEPALIVE_INIT:
            self.count += 1
        return packet


class WrongSequenceNumbers(ConnectionWrapper):
    """Send each continuation frame with a sequence number that is one too high."""

    def write_packet(self, packet):
        is_continuation = not packet[TYPE_BYTE] & INIT_FRAME
        if is_continuation:
            wrong_sequence = (packet[TYPE_BYTE] + 1) & 0x7F
            packet = packet[:TYPE_BYTE] + bytes([wrong_sequence]) + packet[TYPE_BYTE + 1 :]
        self.inner.write_packet(packet)


@contextlib.contextmanager
def unallocated_channel(dev):
    """Make dev send its requests on a channel ID that the token did not allocate."""
    allocated = dev._channel_id
    dev._channel_id = UNALLOCATED_CHANNEL
    try:
        yield
    finally:
        dev._channel_id = allocated


def call_with_timeout(dev, cmd, data, timeout):
    """Send one CTAPHID command. Return the reply, or None if no reply comes in time.

    python-fido2 has no read timeout. If no reply comes, the worker thread stays
    blocked until the device closes at teardown.
    """
    result = {}

    def call():
        try:
            result["reply"] = dev.call(cmd, data)
        except Exception as e:  # noqa: BLE001 - raised again in the caller thread
            result["error"] = e

    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    worker.join(timeout)
    if "error" in result:
        raise result["error"]
    return result.get("reply")
