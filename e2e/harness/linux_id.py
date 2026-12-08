"""The linux-id process under test and the settings that select its backend."""

import os
import pathlib
import subprocess
import time

from fido2.ctap1 import Ctap1
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice, list_descriptors, open_connection

E2E_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO = E2E_DIR.parent
FAKE_PINENTRY = E2E_DIR / "tools" / "fake-pinentry"

BACKENDS = ("memory", "tpm")
BACKEND = os.environ.get("E2E_BACKEND", "memory")
TPM_DEVICE = os.environ.get("E2E_TPM_DEVICE", "/dev/tpmrm0")

VID, PID = 0x15D9, 0x0A37
DEVICE_TIMEOUT = 5.0

# CTAP2 with pinentry skips the prompt for this long after a success (main.go uvCacheTTL).
UV_CACHE_TTL = 5.0


def linux_id_descriptors():
    return [d for d in list_descriptors() if (d.vid, d.pid) == (VID, PID)]


def wait_for_new_device(known_paths, proc, log_path):
    """Open the first linux-id hidraw node that is not in known_paths.

    Other linux-id instances, for example the installed user service, can
    exist at the same time. They are in known_paths.
    """
    deadline = time.monotonic() + DEVICE_TIMEOUT
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"linux-id exited with {proc.returncode}:\n{log_path.read_text()}")
        new = [d for d in linux_id_descriptors() if d.path not in known_paths]
        if new:
            return CtapHidDevice(new[0], open_connection(new[0]))
        time.sleep(0.05)
    raise TimeoutError(
        f"no readable linux-id hidraw node after {DEVICE_TIMEOUT}s "
        f"(check hidraw permissions):\n{log_path.read_text()}"
    )


class LinuxId:
    """One linux-id process with its own HOME, pinentry control file and log."""

    def __init__(self, binary, workdir, backend, tpm_device):
        self.binary = binary
        self.backend = backend
        self.tpm_device = tpm_device
        self.home = workdir / "home"
        self.home.mkdir()
        self.ctl = workdir / "pinentry.ctl"
        self.confirm_log = workdir / "pinentry.log"
        self.log_path = workdir / "linux-id.log"
        self.proc = None
        self.dev = None
        self.pinentry("ok")

    @property
    def creds_file(self):
        return self.home / ".config" / "linux-id" / "creds.json"

    def pinentry(self, mode):
        self.ctl.write_text(mode)

    def confirm_count(self):
        if not self.confirm_log.exists():
            return 0
        return len(self.confirm_log.read_text().splitlines())

    def start(self):
        known_paths = {d.path for d in linux_id_descriptors()}
        with self.log_path.open("a") as log:
            self.proc = subprocess.Popen(self._command(), env=self._environment(), stdout=log, stderr=subprocess.STDOUT)
        try:
            self.dev = wait_for_new_device(known_paths, self.proc, self.log_path)
        except BaseException:
            self.stop()
            raise

    def _command(self):
        command = [self.binary, "--backend", self.backend, "--auth", "pinentry"]
        if self.backend == "tpm":
            command += ["--device", self.tpm_device]
        return command

    def _environment(self):
        return dict(
            os.environ,
            HOME=str(self.home),
            PINENTRY_PATH=str(FAKE_PINENTRY),
            E2E_PINENTRY_CTL=str(self.ctl),
            E2E_PINENTRY_LOG=str(self.confirm_log),
        )

    def stop(self):
        try:
            self._close_device()
        finally:
            self._stop_process()

    def _close_device(self):
        if self.dev is None:
            return
        dev, self.dev = self.dev, None
        dev.close()

    def _stop_process(self):
        if self.proc is None:
            return
        proc, self.proc = self.proc, None
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    def restart(self):
        self.stop()
        self.start()

    def ctap1(self):
        return Ctap1(self.dev)

    def ctap2(self):
        return Ctap2(self.dev)
