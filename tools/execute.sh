#!/bin/bash
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2024  IPFire Team  <info@ipfire.org>                          #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
###############################################################################
#
# This is a helper script that is called after we have created the new
# namespaces to perform further setup. This will be executed on the host.

set -euo pipefail

# Parts of /proc that are not namespaced and where any change would hit the host
PROC_READONLY=(
	"bus"
	"fs"
	"irq"
	"sys"
	"sysrq-trigger"
)

# Makes all sensitive parts of the given procfs read-only
protect_proc() {
	local proc="${1}"

	local path
	for path in "${PROC_READONLY[@]}"; do
		path="${proc}/${path}"

		# Skip anything that does not exist
		if [ ! -e "${path}" ]; then
			continue
		fi

		mount --bind "${path}" "${path}"
		mount -o remount,bind,ro "${path}"
	done
}

# Changes into the new root and runs the given command there
enter_root() {
	local root="${1}"
	shift

	# The place where the previous root is going to show up. This has to be
	# inside the new root and is on the tmpfs that is mounted to /tmp.
	local oldroot="tmp/.oldroot"

	# Unlike chroot, pivot_root allows us to remove the filesystem of the host
	# from our mount namespace, so that there is no way back. To get rid of
	# it, we need to be able to call umount after we have changed into the
	# new root, which is not available very early in the build.
	if chroot "${root}" umount --version &>/dev/null && \
			mkdir -p "${root}/${oldroot}" && \
			cd "${root}" && pivot_root . "${oldroot}" 2>/dev/null; then
		cd /

		# Detach the previous root. This must not fail, because it would
		# otherwise be accessible in /tmp.
		umount --lazy "/${oldroot}"
		rmdir "/${oldroot}" 2>/dev/null || :

		exec "$@"
	fi

	# Fall back to chroot
	exec chroot "${root}" "$@"
}

main() {
	local proc=
	local root=

	# Parse the command line
	while [ $# -gt 0 ]; do
		case "${1}" in
			--proc=*)
				proc="${1#*=}"
				;;

			--root=*)
				root="${1#*=}"
				;;

			# The rest is the command
			*)
				break
				;;
		esac
		shift
	done

	# Bring up the loopback interface
	ip link set lo up &>/dev/null

	# Protect /proc
	if [ -n "${proc}" ]; then
		protect_proc "${proc}"
	fi

	# We must not ignore any signals here, because that would be inherited by
	# everything we launch and nobody would be able to interrupt anything.

	# Change into the new root and run the command there
	if [ -n "${root}" ]; then
		enter_root "${root}" "$@"
	fi

	# Replace this script with the given command
	exec "$@"
}

main "$@"
