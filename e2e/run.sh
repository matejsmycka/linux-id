#!/usr/bin/env bash
# Build linux-id and run the E2E suite against the real uhid/hidraw stack.
# Env: E2E_BACKEND=memory|tpm (default memory), E2E_TPM_DEVICE, E2E_TPM_DEVICE_ALT.
# Extra arguments go to pytest.
set -euo pipefail

e2e_dir=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$e2e_dir")
work="" # temporary directory for the built binary, set in main

fail() {
	echo "e2e: $*" >&2
	exit 1
}

cleanup() {
	if [ -n "$work" ]; then
		rm -rf "$work"
	fi
}

check_uhid() {
	[ -e /dev/uhid ] || fail "/dev/uhid is missing. Load the module: sudo modprobe uhid"
	[ -w /dev/uhid ] || fail "/dev/uhid is not writable by $(id -un). Install the udev rule from install.sh, or: sudo chmod 666 /dev/uhid"
}

check_writable() {
	[ -w "$1" ] || fail "$1 is not writable by $(id -un)"
}

check_tpm() {
	check_writable "${E2E_TPM_DEVICE:-/dev/tpmrm0}"
	if [ -n "${E2E_TPM_DEVICE_ALT:-}" ]; then
		check_writable "$E2E_TPM_DEVICE_ALT"
	fi
}

build_linux_id() {
	(cd "$repo" && go build -o "$work/linux-id" .)
}

main() {
	export E2E_BACKEND="${E2E_BACKEND:-memory}"

	check_uhid
	if [ "$E2E_BACKEND" = tpm ]; then
		check_tpm
	fi

	trap cleanup EXIT
	work=$(mktemp -d)
	build_linux_id
	export E2E_BINARY="$work/linux-id"

	# No exec here: the shell must stay alive to run the cleanup trap.
	python3 -m pytest "$e2e_dir/tests" -v "$@"
}

main "$@"
