import os
import subprocess

import pytest

from harness.linux_id import BACKEND, BACKENDS, REPO, TPM_DEVICE, LinuxId


def pytest_configure():
    # linux-id starts with an unknown --backend value and then fails on the first request.
    if BACKEND not in BACKENDS:
        raise pytest.UsageError(f"E2E_BACKEND={BACKEND!r} is not one of {BACKENDS}")


@pytest.fixture(scope="session")
def binary(tmp_path_factory):
    prebuilt = os.environ.get("E2E_BINARY")
    if prebuilt:
        return prebuilt
    out = tmp_path_factory.mktemp("bin") / "linux-id"
    subprocess.run(["go", "build", "-o", str(out), "."], cwd=REPO, check=True)
    return str(out)


# Function scope is required: cachingVerifier (main.go) skips the prompt for
# 5 seconds after a success. A new process gives each test a clean cache.
@pytest.fixture
def linux_id(binary, tmp_path):
    inst = LinuxId(binary, tmp_path, BACKEND, TPM_DEVICE)
    inst.start()
    yield inst
    inst.stop()
    print(f"--- linux-id log ---\n{inst.log_path.read_text()}")


def pytest_report_header():
    return f"linux-id backend: {BACKEND}" + (f" ({TPM_DEVICE})" if BACKEND == "tpm" else "")
