#!/bin/bash
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2023 IPFire Team  <info@ipfire.org>                           #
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

log() {
	local message="${@}"

	logger -t "extrahd" "${message}"
}

err() {
	local message="${@}"

	echo "${message}" >&2
	log "${message}"
}

# Reports the current stage of a long-running operation to the caller.
progress() {
	/usr/bin/printf 'PROGRESS=%s %s\n' "${1}" "${2}" 2>/dev/null || true
}

get_disk_serial() {
	local device="${1}"
	local line
	local serial=""

	while IFS= read -r line; do
		case "${line}" in
			ID_SERIAL=*)
				serial="${line#ID_SERIAL=}"
				break
				;;
		esac
	done < <(/bin/udevadm info --query=property --name="/dev/${device}" 2>/dev/null)

	printf '%s' "${serial}"
}

resolve_disk_by_serial() {
	local serial="${1}"
	local path device candidate
	local found=""
	local count=0

	for path in /sys/block/*; do
		[ -e "${path}" ] || continue
		device="${path##*/}"

		# Only consider physical whole disks
		if [[ ! "${device}" =~ ^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$ ]]; then
			continue
		fi

		[ -b "/dev/${device}" ] || continue
		[ -e "${path}/partition" ] && continue

		candidate="$(get_disk_serial "${device}")"
		[ -n "${candidate}" ] || continue
		[ "${candidate}" = "${serial}" ] || continue

		found="${device}"
		count=$((count + 1))
	done

	if [ "${count}" -eq 0 ]; then
		err "No disk with serial '${serial}' was found."
		return 1
	elif [ "${count}" -gt 1 ]; then
		err "More than one disk matches serial '${serial}'."
		return 1
	fi

	printf '%s\n' "${found}"
	return 0
}

prepare_disk() {
	local serial="${1}"
	local filesystem="${2}"
	local erase="${3}"

	local disk disk_path diskdev
	local entry node holder
	local dev_ids=""
	local swdev swtype rest swreal nodereal
	local mnt_id parent majmin root mpoint opts rest
	local type pttype dirty=0
	local btrfs_devices
	local disk_size out partition partdev uuid
	local try=0

	# Do not abort the disk operation if the web page is closed
	trap '' PIPE

	if [ -z "${serial}" ] || [ -z "${filesystem}" ]; then
		err "Usage: extrahd.pl prepare-disk <serial> <ext4|btrfs> [erase]"
		return 1
	fi

	case "${filesystem}" in
		ext4|btrfs)
			;;
		*)
			err "Unsupported filesystem '${filesystem}'. Supported filesystems are ext4 and btrfs."
			return 1
			;;
	esac

	if [ -n "${erase}" ] && [ "${erase}" != "erase" ]; then
		err "Invalid confirmation argument."
		return 1
	fi

	if [[ ! "${serial}" =~ ^[[:print:]]+$ ]] || [ "${#serial}" -gt 128 ]; then
		err "Invalid disk serial."
		return 1
	fi

	progress 5 checking

	# Serialise disk initialisation so two requests cannot interfere
	exec 8>"/var/lock/extrahd.lock" || {
		err "Could not open the lock file."
		return 1
	}
	if ! /usr/bin/flock --nonblock 8; then
		err "Another disk operation is already in progress."
		return 1
	fi

	disk="$(resolve_disk_by_serial "${serial}")" || return 1
	diskdev="/dev/${disk}"
	disk_path="/sys/block/${disk}"

	[ -b "${diskdev}" ] || {
		err "Block device ${diskdev} does not exist."
		return 1
	}

	if [ "$(cat "${disk_path}/ro" 2>/dev/null)" != "0" ]; then
		err "Disk ${diskdev} is read-only."
		return 1
	fi

	disk_size="$(cat "${disk_path}/size" 2>/dev/null)"
	if [[ ! "${disk_size}" =~ ^[0-9]+$ ]] || [ "${disk_size}" -le 0 ]; then
		err "Disk ${diskdev} has an invalid size."
		return 1
	fi

	# Collect the whole disk and all of its partitions
	local nodes=("${disk}")
	for entry in /sys/block/"${disk}"/*; do
		[ -e "${entry}/partition" ] || continue
		nodes+=("${entry##*/}")
	done

	# Remember the major:minor numbers of the disk and its partitions
	for node in "${nodes[@]}"; do
		if [ ! -r "/sys/class/block/${node}/dev" ]; then
			err "Could not read device information for ${node}."
			return 1
		fi
		dev_ids="${dev_ids}$(cat "/sys/class/block/${node}/dev") "
	done

	# Refuse if the disk or any of its partitions is mounted
	if [ -r /proc/self/mountinfo ]; then
		while read -r mnt_id parent majmin root mpoint opts rest; do
			[ -n "${majmin}" ] || continue
			case " ${dev_ids}" in
				*" ${majmin} "*)
					err "Disk ${diskdev} is mounted (${mpoint}); refusing to initialize it."
					return 1
					;;
			esac
		done < /proc/self/mountinfo
	fi

	# Refuse if the disk is used as swap
	if [ -r /proc/swaps ]; then
		while read -r swdev swtype rest; do
			[ -n "${swdev}" ] || continue
			[ "${swdev}" = "Filename" ] && continue

			swreal="$(readlink -f "${swdev}" 2>/dev/null || true)"
			for node in "${nodes[@]}"; do
				nodereal="$(readlink -f "/dev/${node}" 2>/dev/null || true)"
				if [ -n "${swreal}" ] && [ "${swreal}" = "${nodereal}" ]; then
					err "Disk ${diskdev} is used as swap; refusing to initialize it."
					return 1
				fi
			done
		done < /proc/swaps
	fi

	# Refuse if the disk or a partition is held by device mapper, mdraid, etc.
	for node in "${nodes[@]}"; do
		for holder in /sys/class/block/"${node}"/holders/*; do
			[ -e "${holder}" ] || continue
			err "Disk ${diskdev} is in use by ${holder##*/}; refusing to initialize it."
			return 1
		done
	done

	# Refuse stacked/RAID/LVM/encrypted disks regardless of confirmation
	for node in "${nodes[@]}"; do
		type="$(/sbin/blkid -p -o value -s TYPE "/dev/${node}" 2>/dev/null | head -n 1 | tr -d '[:space:]')"
		case "${type}" in
			LVM2_member|linux_raid_member|swap|crypto_LUKS|zfs_member|ceph)
				err "Disk ${diskdev} contains a ${type} signature; refusing to initialize it."
				return 1
				;;
			btrfs)
				# A single-device btrfs filesystem can be re-initialized like
				# any other file system, but never wipe a member of a btrfs
				# volume that spans multiple devices.
				btrfs_devices="$(/usr/bin/btrfs filesystem show "/dev/${node}" 2>/dev/null \
					| sed -n 's/.*Total devices[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n 1)"
				case "${btrfs_devices}" in
					""|*[!0-9]*)
						err "Could not determine the number of devices of the btrfs filesystem on ${diskdev}; refusing to initialize it."
						return 1
						;;
				esac
				if [ "${btrfs_devices}" -gt 1 ]; then
					err "Disk ${diskdev} is part of a btrfs filesystem spanning ${btrfs_devices} devices; refusing to initialize it."
					return 1
				fi
				;;
		esac
		[ -n "${type}" ] && dirty=1
	done

	pttype="$(/sbin/blkid -p -o value -s PTTYPE "${diskdev}" 2>/dev/null | head -n 1 | tr -d '[:space:]')"
	[ -n "${pttype}" ] && dirty=1
	[ "${#nodes[@]}" -gt 1 ] && dirty=1

	if [ "${dirty}" -eq 1 ] && [ "${erase}" != "erase" ]; then
		err "Disk ${diskdev} is not empty. Pass 'erase' to confirm that all data will be destroyed."
		return 1
	fi

	log "Initializing disk ${diskdev} (serial: ${serial}) as ${filesystem}"

	progress 20 wiping

	# Remove old signatures before writing the new partition table
	for node in "${nodes[@]}"; do
		/sbin/wipefs --all --force "/dev/${node}" >/dev/null 2>&1 || true
	done
	/usr/sbin/partprobe "${diskdev}" >/dev/null 2>&1 || true

	progress 40 partitioning

	# The fs-type argument of parted only selects the GPT partition type
	# (Linux filesystem data), which is the same for ext4 and btrfs.
	if ! out="$(/usr/sbin/parted -s "${diskdev}" -a optimal mklabel gpt mkpart data ext4 1MiB 100% 2>&1)"; then
		err "Failed to create a new partition table on ${diskdev}: ${out}"
		return 1
	fi

	/usr/sbin/partprobe "${diskdev}" >/dev/null 2>&1 || true
	/bin/udevadm settle >/dev/null 2>&1 || true

	progress 60 waiting

	# Wait for the new partition to appear
	partition=""
	while [ -z "${partition}" ] && [ "${try}" -lt 20 ]; do
		for entry in /sys/block/"${disk}"/*; do
			[ -e "${entry}/partition" ] || continue
			if [ "$(cat "${entry}/partition" 2>/dev/null)" = "1" ]; then
				partition="${entry##*/}"
				break
			fi
		done
		[ -n "${partition}" ] && [ ! -b "/dev/${partition}" ] && partition=""
		[ -n "${partition}" ] || {
			sleep 1
			try=$((try + 1))
		}
	done

	if [ -z "${partition}" ]; then
		err "The new partition did not appear on ${diskdev}."
		return 1
	fi
	partdev="/dev/${partition}"

	progress 75 formatting

	if [ "${filesystem}" = "btrfs" ]; then
		if ! out="$(/usr/bin/mkfs.btrfs -f "${partdev}" 2>&1)"; then
			err "Failed to create the btrfs filesystem on ${partdev}: ${out}"
			return 1
		fi
	else
		if ! out="$(/sbin/mkfs.ext4 -q -F "${partdev}" 2>&1)"; then
			err "Failed to create the ext4 filesystem on ${partdev}: ${out}"
			return 1
		fi
	fi

	/bin/udevadm settle >/dev/null 2>&1 || true

	progress 95 uuid

	uuid=""
	try=0
	while [ -z "${uuid}" ] && [ "${try}" -lt 10 ]; do
		uuid="$(/sbin/blkid -c /dev/null -s UUID -o value "${partdev}" 2>/dev/null | head -n 1)"
		[ -n "${uuid}" ] || {
			/bin/udevadm settle >/dev/null 2>&1 || true
			sleep 1
			try=$((try + 1))
		}
	done

	log "Initialized ${diskdev}: created ${partdev} (UUID ${uuid:-unknown})"

	/usr/bin/printf 'PARTITION=%s\n' "${partdev}" 2>/dev/null || true
	[ -n "${uuid}" ] && { /usr/bin/printf 'UUID=%s\n' "${uuid}" 2>/dev/null || true; }

	return 0
}

extrahd_mount() {
	local _mountpoint="${1}"

	local device
	local filesystem
	local mountpoint
	local rest
	local failed=0

	while IFS=';' read -r device filesystem mountpoint rest; do
		# Filter by UUID or mountpoint
		case "${_mountpoint}" in
			UUID=*)
				if [ "${device}" != "${_mountpoint}" ]; then
					continue
				fi
				;;

			/*)
				if [ -n "${_mountpoint}" ] && [ "${mountpoint}" != "${_mountpoint}" ]; then
					continue
				fi
				;;
		esac

		# Check that the mountpoint starts with a slash
		if [ "${mountpoint:0:1}" != "/" ]; then
			log "Skipping invalid mountpoint: ${mountpoint}"
			continue
		fi

		# Skip mounting if something is already mounted at the mountpoint
		if mountpoint "${mountpoint}" &>/dev/null; then
			continue
		fi

		# Ensure the mountpoint exists
		mkdir --parents --mode=777 "${mountpoint}" &>/dev/null

		if mount --types "${filesystem}" --options nosuid,nodev,noatime "${device}" "${mountpoint}"; then
			log "Successfully mounted ${device} to ${mountpoint}"
		else
			log "Could not mount ${device} to ${mountpoint}: $?"
			failed=1
		fi
	done < /var/ipfire/extrahd/devices

	return ${failed}
}

extrahd_umount() {
	local _mountpoint="${1}"

	local device
	local filesystem
	local mountpoint
	local rest
	local failed=0

	while IFS=';' read -r device filesystem mountpoint rest; do
		# Filter by UUID or mountpoint
		case "${_mountpoint}" in
			UUID=*)
				if [ "${device}" != "${_mountpoint}" ]; then
					continue
				fi
				;;

			/*)
				if [ -n "${_mountpoint}" ] && [ "${mountpoint}" != "${_mountpoint}" ]; then
					continue
				fi
				;;
		esac

		# Do not try to umount if nothing is mounted
		if ! mountpoint "${mountpoint}" &>/dev/null; then
			continue
		fi

		# Umount and try lazy umount if failed
		if umount --quiet --recursive "${mountpoint}" || \
				umount --quiet --recursive --lazy "${mountpoint}"; then
			log "Successfully umounted ${device} from ${mountpoint}"
		else
			log "Could not umount ${device} from ${mountpoint}: $?"
			failed=1
		fi
	done < /var/ipfire/extrahd/devices
}

handle_udev_event() {
	case "${ACTION}" in
		add)
			if [ -n "${ID_FS_UUID}" ]; then
				extrahd_mount "UUID=${ID_FS_UUID}" || return $?
			fi
			;;
	esac

	return 0
}

main() {
	local command="${1}"
	shift

	local rc=0

	case "${command}" in
		mount)
			extrahd_mount "${@}" || rc="${?}"
			;;
		umount)
			extrahd_umount "${@}" || rc="${rc}"
			;;
		udev-event)
			handle_udev_event "${@}" || rc="${rc}"
			;;
		scanhd)
			exec /usr/local/bin/scanhd "${@}"
			;;
		prepare-disk)
			prepare_disk "${@}" || rc="${?}"
			;;

		# No command
		"")
			echo "${0}: No command given" >&2
			rc=2
			;;

		# Unknown command
		*)
			echo "${0}: Unsupported command: ${command}" >&2
			rc=2
			;;
	esac

	return ${rc}
}

# Call main()
main "${@}" || exit ${?}
