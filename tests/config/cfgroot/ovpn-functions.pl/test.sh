#!/bin/bash

SCRIPT_PATH="$(dirname "$(readlink -f "$0")")"

ROOT="$(readlink -f "${SCRIPT_PATH}/../../../..")"

. ${ROOT}/tests/lib.sh

n2n_status() {
	perl "${SCRIPT_PATH}/n2n_status.pl" "${ROOT}/config/cfgroot/ovpn-functions.pl" "$@"
}

# Run n2n_status() against a fake management interface replying with the given
# state history and check the result
test_n2n_status() {
	local data="${1}"
	local expected="${2}"
	local status

	status="$(n2n_status "${data}")"

	if [[ "${status}" == "${expected}" ]]; then
		log_test_succeded "n2n_status() returns '${status}' for '${data##*/}'"
		return 0
	else
		log_test_failed "n2n_status() returns '${status}' for '${data##*/}' and not '${expected}'"
		return 1
	fi
}

if ! perl -MNet::Telnet -e 1 &>/dev/null; then
	log_test_failed "The perl module Net::Telnet is not installed"
	exit 1
fi

# The tunnel came up
test_n2n_status "${SCRIPT_PATH}/data/connected" "CONNECTED"

# A new session that never completes does not affect the tunnel (#13897)
test_n2n_status "${SCRIPT_PATH}/data/connected_stray_session" "CONNECTED"

# Notifications are ignored
test_n2n_status "${SCRIPT_PATH}/data/notifications" "CONNECTED"

# The tunnel went down and came back up
test_n2n_status "${SCRIPT_PATH}/data/reconnected" "CONNECTED"

# The process has been running for a long time
test_n2n_status "${SCRIPT_PATH}/data/truncated" "CONNECTED"

# The tunnel went down
test_n2n_status "${SCRIPT_PATH}/data/reconnecting" "DISCONNECTED"

# The tunnel never came up
test_n2n_status "${SCRIPT_PATH}/data/never_connected" "DISCONNECTED"

# A state containing "END" does not end the history early
test_n2n_status "${SCRIPT_PATH}/data/auth_pending" "DISCONNECTED"

# The process is exiting
test_n2n_status "${SCRIPT_PATH}/data/exiting" "DISCONNECTED"

# No states at all
test_n2n_status "${SCRIPT_PATH}/data/empty" "DISCONNECTED"

# The management interface closes the connection
test_n2n_status --close "DISCONNECTED"

# The management interface is not running
test_n2n_status --no-server "DISCONNECTED"
