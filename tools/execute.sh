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
#
# We are running as root in a user namespace (or as real root) and have just
# been given a private mount namespace. That means that nothing we mount here
# will be visible outside, and that it will all vanish when the last process
# in the namespace terminates. There is nothing to clean up.

set -euo pipefail

# Parts of /proc that are not namespaced and where any change would hit the host
PROC_READONLY=(
	"bus"
	"fs"
	"irq"
	"sys"
	"sysrq-trigger"
)

# Devices that we make available in /dev
#
# We cannot use mknod in a user namespace, so we bind-mount the devices of the
# host. We still only expose what is required, so that the build environment
# is not able to find any block devices, etc.
DEVICES=(
	"console"
	"full"
	"null"
	"random"
	"tty"
	"urandom"
	"zero"
)

# Directories of the host that are made available in /usr/src (read-only)
SRC_DIRS=(
	"cache"
	"config"
	"doc"
	"html"
	"lfs"
	"po"
	"src"
)

# Directories of the host that are made available in /usr/src (writable)
SRC_DIRS_RW=(
	"ccache"
	"images"
	"log"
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

		mount --bind -o ro "${path}" "${path}"
	done
}

# Makes the given directory the new root directory and removes the previous
# root directory from our mount namespace, so that there is no way back.
#
# The previous root is stacked on top of the new root and must be detached,
# because otherwise it is still reachable. For example, ".." in a symlink in
# the new root would lead into the previous root.
#
# After the pivot we can neither reach the previous root through the root nor
# the working directory, and the new root does not have umount (and we do not
# want it to depend on that). We therefore keep a file descriptor of the
# previous root, change into it through /proc and unmount it with the tools of
# the host. Those have to be run with their own dynamic linker and libraries,
# because the ones of the new root are not compatible, or not there at all.
# The directory must be a mountpoint, and /proc must be mounted in it.
change_root() {
	local umount="$(command -v umount)" loader="" libpath="" line path

	if [ -z "${umount}" ]; then
		echo "Could not find umount" >&2
		return 1
	fi

	# Symlinks would be resolved in the new root, so use the real paths. All
	# paths are relative to the previous root from here on.
	umount="$(readlink -f "${umount}")"

	# Find the dynamic linker and the libraries that umount needs. The ldd of
	# the toolchain is in PATH, too, but it only knows the dynamic linker of
	# the toolchain which cannot load the libraries of the host. Therefore
	# ask the ldd of the host.
	local ldd="$(PATH="/usr/bin:/bin:/usr/sbin:/sbin" command -v ldd)"

	while read -r line; do
		case "${line}" in
			# Libraries that could not be found
			*"not found"*)
				;;

			# Some systems (e.g. Arch Linux) list the dynamic linker with
			# its absolute path in front of the arrow, too
			/*"=>"*)
				path="${line#*=> }"
				loader="$(readlink -f "${path%% *}")"
				;;

			*"=>"*)
				path="${line#*=> }"
				path="$(readlink -f "${path%% *}")"

				libpath="${libpath:+${libpath}:}.${path%/*}"
				;;
			/*)
				loader="$(readlink -f "${line%% *}")"
				;;
		esac
	done < <("${ldd:-false}" "${umount}" 2>/dev/null || :)

	# Keep a reference to the previous root
	local oldroot
	exec {oldroot}</

	cd "${1}"
	pivot_root . .

	# Change into the previous root and detach it
	cd "/proc/self/fd/${oldroot}"

	if [ -n "${loader}" ]; then
		".${loader}" --library-path "${libpath}" ".${umount}" --lazy .
	else
		".${umount}" --lazy .
	fi

	# Do not leak the reference to the previous root
	exec {oldroot}<&-

	cd /
}

# Makes the sources, logs, ccache and images available in /usr/src of the given
# root directory.
mount_sources() {
	local root="${1}"

	local dir

	# Optionally make /usr/src a ramdisk, so that the sources do not have to
	# be extracted to disk. Everything that needs to be kept is bind-mounted
	# below, and the rest is gone when the command terminates.
	if [ "${RAMDISK}" = "true" ]; then
		mkdir -p "${root}/usr/src"
		mount build_usr_src "${root}/usr/src" \
			-t tmpfs -o "size=8G,nr_inodes=1M,mode=1777"
	fi

	# Create all mountpoints
	local mountpoints=()
	for dir in "${SRC_DIRS[@]}" "${SRC_DIRS_RW[@]}"; do
		mountpoints+=( "${root}/usr/src/${dir}" )
	done
	mkdir -p "${mountpoints[@]}"

	# Read-only
	for dir in "${SRC_DIRS[@]}"; do
		mount --bind -o ro "${BASEDIR}/${dir}" "${root}/usr/src/${dir}"
	done

	# The configuration may be writable
	if [ "${CONFIG_RW}" = "true" ]; then
		mount -o remount,bind,rw "${root}/usr/src/config"
	fi

	# Writable
	mount --bind "${CCACHE_DIR}"	"${root}/usr/src/ccache"
	mount --bind "${IMAGES_DIR}"	"${root}/usr/src/images"
	mount --bind "${LOG_DIR}"		"${root}/usr/src/log"
}

# Sets up the filesystem layout of the build environment in the build directory
setup_root() {
	local root="${BUILD_DIR}"

	# Create all mountpoints
	mkdir -p "${root}"/{dev,etc,proc,root,sys,tmp}

	# pivot_root requires that the new root is a mountpoint. We use a recursive
	# bind mount, because a non-recursive one is refused if there are any
	# mounts below the directory that we have inherited from the host.
	mount --rbind "${root}" "${root}"

	# Mount a new /proc so that the build environment does not see any
	# foreign processes
	mount build_proc "${root}/proc" -t proc -o "nosuid,nodev,noexec"

	# Create a new, minimal /dev
	mount build_dev "${root}/dev" \
		-t tmpfs -o "nosuid,mode=0755,size=4m,nr_inodes=64k"

	local name
	for name in "${DEVICES[@]}"; do
		# Skip any devices that the host does not give us
		if [ ! -c "/dev/${name}" ]; then
			continue
		fi

		: > "${root}/dev/${name}"
		mount --bind "/dev/${name}" "${root}/dev/${name}"
	done

	# Create the usual symlinks
	ln -s "/proc/self/fd"		"${root}/dev/fd"
	ln -s "/proc/self/fd/0"		"${root}/dev/stdin"
	ln -s "/proc/self/fd/1"		"${root}/dev/stdout"
	ln -s "/proc/self/fd/2"		"${root}/dev/stderr"
	ln -s "pts/ptmx"			"${root}/dev/ptmx"

	# Create mountpoints
	mkdir -p "${root}"/dev/{pts,shm}

	# Mount a new /dev/pts
	mount build_dev_pts "${root}/dev/pts" \
		-t devpts -o "nosuid,noexec,newinstance,ptmxmode=0666,mode=620"

	# Mount a new /dev/shm
	mount build_dev_shm "${root}/dev/shm" \
		-t tmpfs -o "nosuid,nodev,strictatime,mode=1777,size=1024m"

	# Mount a new /tmp
	mount build_tmp "${root}/tmp" \
		-t tmpfs -o "nosuid,nodev,strictatime,size=4G,nr_inodes=1M,mode=1777"

	# Make /sys available (read-only)
	mount --rbind -o ro /sys "${root}/sys"
	mount -o remount,rbind,ro "${root}/sys" 2>/dev/null || :

	# Make all sources available
	mount_sources "${root}"

	# Bind-mount files required for networking
	if [ "${NETWORK}" = "true" ]; then
		local file
		for file in /etc/resolv.conf /etc/hosts; do
			# Skip if the source file does not exist
			if [ ! -e "${file}" ]; then
				continue
			fi

			# Create the destination if it does not exist
			if [ ! -e "${root}${file}" ]; then
				: > "${root}${file}"
			fi

			mount --bind -o ro "${file}" "${root}${file}"
		done
	fi

	# Make the QEMU helper available
	if [ -n "${QEMU_HELPER}" ]; then
		mkdir -p "${root}$(dirname "${QEMU_HELPER}")"
		: > "${root}${QEMU_HELPER}"
		mount --bind -o ro "${QEMU_HELPER}" "${root}${QEMU_HELPER}"
	fi

	# Protect /proc
	protect_proc "${root}/proc"

	change_root "${root}"
}

# Makes the toolchain available at its final path in the root directory of the
# host (where we cannot create anything, unless we are root), and makes the
# sources available in the build directory.
#
# While we are building the toolchain, everything is linked against the final
# location of the toolchain, so it has to be reachable under that path. To not
# have to touch the host, we build a new root directory in a tmpfs that looks
# exactly like the one of the host, plus the path to the toolchain.
setup_tools() {
	local source="${BUILD_DIR}${TOOLS_DIR}"

	# Nothing to do if there is no toolchain
	if [ ! -d "${source}" ]; then
		return 0
	fi

	local new="$(mktemp --directory)"
	local entry name

	mount build_root "${new}" -t tmpfs -o "mode=0755,size=1m,nr_inodes=1k"

	for entry in /*; do
		name="${entry#/}"

		# Skip anything that we replace
		if [ "${entry}" = "${TOOLS_DIR}" ]; then
			continue
		fi

		# Copy symlinks
		if [ -h "${entry}" ]; then
			ln -s "$(readlink "${entry}")" "${new}/${name}"

		# Bind-mount directories recursively, for the same reason as above
		elif [ -d "${entry}" ]; then
			mkdir "${new}/${name}"
			mount --rbind "${entry}" "${new}/${name}"
		fi
	done

	# Mount the toolchain
	mkdir -p "${new}${TOOLS_DIR}"
	mount --bind "${source}" "${new}${TOOLS_DIR}"

	# The build directory is also used from the outside while building the
	# toolchain, so the sources have to be available there, too
	mount_sources "${new}${BUILD_DIR}"

	change_root "${new}"

	# The directory that we have used for the new root is most likely below
	# /tmp, which we have just made available in the new root, including the
	# mount of the new root itself. Get rid of that and remove the directory.
	umount --lazy "${new}" 2>/dev/null || :
	rmdir "${new}" 2>/dev/null || :
}

main() {
	local chroot="false"
	local chdir=

	# Parameters for the setup
	BASEDIR=
	BUILD_DIR=
	CCACHE_DIR=
	CONFIG_RW="false"
	IMAGES_DIR=
	LOG_DIR=
	NETWORK="false"
	QEMU_HELPER=
	RAMDISK="false"
	TOOLS_DIR=

	# Parse the command line
	while [ $# -gt 0 ]; do
		case "${1}" in
			--basedir=*)
				BASEDIR="${1#*=}"
				;;
			--build-dir=*)
				BUILD_DIR="${1#*=}"
				;;
			--ccache-dir=*)
				CCACHE_DIR="${1#*=}"
				;;
			--chdir=*)
				chdir="${1#*=}"
				;;
			--chroot)
				chroot="true"
				;;
			--config-rw)
				CONFIG_RW="true"
				;;
			--images-dir=*)
				IMAGES_DIR="${1#*=}"
				;;
			--log-dir=*)
				LOG_DIR="${1#*=}"
				;;
			--network)
				NETWORK="true"
				;;
			--qemu-helper=*)
				QEMU_HELPER="${1#*=}"
				;;
			--ramdisk)
				RAMDISK="true"
				;;
			--tools-dir=*)
				TOOLS_DIR="${1#*=}"
				;;

			# The rest is the command
			*)
				break
				;;
		esac
		shift
	done

	# Bring up the loopback interface
	ip link set lo up &>/dev/null || :

	# We must not ignore any signals here, because that would be inherited by
	# everything we launch and nobody would be able to interrupt anything.

	# Either change into the build environment, or stay on the host and make
	# the toolchain available
	if [ "${chroot}" = "true" ]; then
		setup_root

		# The default working directory is the home directory
		: "${chdir:=/root}"
	else
		# Mount a new /proc so that the build environment does not see any
		# foreign processes
		mount build_proc /proc -t proc -o "nosuid,nodev,noexec"

		setup_tools

		: "${chdir:=${BASEDIR}}"
	fi

	cd "${chdir}"

	# Replace this script with the given command
	exec "$@"
}

main "$@"
