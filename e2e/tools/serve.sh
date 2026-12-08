#!/usr/bin/env bash
# Run an isolated linux-id for external FIDO clients and test suites.
# It uses a temporary HOME and the fake pinentry, which confirms every prompt.
# The script prints the hidraw node of this instance. Press Ctrl-C to stop it.
#
# Usage: serve.sh [linux-id flags]      (default: --backend memory)
# Env:   SERVE_PINENTRY=ok|cancel|delay:N  (default: ok)
set -euo pipefail

tools_dir=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$tools_dir/../.." && pwd)
hid_id="HID_ID=0003:000015D9:00000A37"
node_timeout_steps=50 # 50 x 0.1 s

work=""  # temporary directory, set in main
child="" # PID of linux-id, set in start_linux_id

fail() {
	echo "serve: $*" >&2
	exit 1
}

cleanup() {
	if [ -n "$child" ]; then
		kill "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	if [ -n "$work" ]; then
		rm -rf "$work"
	fi
}

# Print the /dev path of each linux-id hidraw node. sysfs needs no read access to the node.
linux_id_nodes() {
	grep -l "^$hid_id\$" /sys/class/hidraw/*/device/uevent 2>/dev/null |
		sed 's|^/sys/class/hidraw/\([^/]*\)/.*|/dev/\1|' || true
}

# Print the linux-id nodes that are not in the list $1 (one path for each line).
new_linux_id_nodes() {
	local known=$1
	linux_id_nodes | grep -vxF -f <(printf '%s\n' "$known") || true
}

build_linux_id() {
	(cd "$repo" && go build -o "$work/linux-id" .)
}

# Start linux-id in the background with its own HOME and the fake pinentry. Set $child.
start_linux_id() {
	mkdir "$work/home"
	echo "${SERVE_PINENTRY:-ok}" >"$work/pinentry.ctl"

	# The subshell keeps the exports away from the rest of this script.
	(
		export HOME="$work/home"
		export PINENTRY_PATH="$tools_dir/fake-pinentry"
		export E2E_PINENTRY_CTL="$work/pinentry.ctl"
		exec "$work/linux-id" --auth pinentry "$@"
	) &
	child=$!
}

# Print the node that this instance created. Other instances are in the list $1.
wait_for_new_node() {
	local known=$1 node
	for _ in $(seq "$node_timeout_steps"); do
		node=$(new_linux_id_nodes "$known" | head -n1)
		if [ -n "$node" ]; then
			echo "$node"
			return 0
		fi
		kill -0 "$child" 2>/dev/null || fail "linux-id exited before it created a device"
		sleep 0.1
	done
	fail "no new linux-id hidraw node after 5 s"
}

main() {
	local known_nodes node

	[ -w /dev/uhid ] || fail "/dev/uhid is not writable by $(id -un)"
	if [ "$#" -eq 0 ]; then
		set -- --backend memory
	fi

	trap cleanup EXIT
	trap 'exit 130' INT TERM
	work=$(mktemp -d)

	build_linux_id
	known_nodes=$(linux_id_nodes)
	start_linux_id "$@"
	node=$(wait_for_new_node "$known_nodes")

	echo "linux-id test instance: $node (HOME=$work/home). Press Ctrl-C to stop." >&2
	echo "$node"
	wait "$child"
}

main "$@"
