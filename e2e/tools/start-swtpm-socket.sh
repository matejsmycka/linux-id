#!/usr/bin/env bash
# Start one swtpm instance on a Unix socket. Needs no root and no kernel module.
# Prints the socket path on stdout.
# Stop it with: swtpm_ioctl -s --unix STATE_DIR/ctrl.sock   (package swtpm-tools)
# A signal does not stop it where the AppArmor profile for swtpm is active.
# Usage: start-swtpm-socket.sh STATE_DIR
set -euo pipefail

socket_timeout_steps=50 # 50 x 0.1 s

fail() {
	local state=$1
	shift
	echo "start-swtpm-socket: $*" >&2
	cat "$state/swtpm.log" >&2 2>/dev/null || true
	exit 1
}

start_swtpm() {
	local state=$1
	swtpm socket --tpm2 --daemon \
		--server type=unixio,path="$state/tpm.sock" \
		--ctrl type=unixio,path="$state/ctrl.sock" \
		--tpmstate dir="$state" \
		--pid file="$state/swtpm.pid" \
		--log file="$state/swtpm.log" \
		--flags not-need-init,startup-clear
}

wait_for_socket() {
	local sock=$1
	for _ in $(seq "$socket_timeout_steps"); do
		[ -S "$sock" ] && return 0
		sleep 0.1
	done
	return 1
}

main() {
	local state=${1:?usage: start-swtpm-socket.sh STATE_DIR}
	local sock="$state/tpm.sock"

	command -v swtpm >/dev/null || fail "$state" "swtpm is not installed"
	mkdir -p "$state"
	# Sockets of an earlier instance in the same directory are stale.
	rm -f "$sock" "$state/ctrl.sock"

	start_swtpm "$state" || fail "$state" "swtpm did not start"
	wait_for_socket "$sock" || fail "$state" "swtpm did not create $sock"
	echo "$sock"
}

main "$@"
