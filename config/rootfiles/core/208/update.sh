#!/bin/bash
############################################################################
#                                                                          #
# This file is part of the IPFire Firewall.                                #
#                                                                          #
# IPFire is free software; you can redistribute it and/or modify           #
# it under the terms of the GNU General Public License as published by     #
# the Free Software Foundation; either version 3 of the License, or        #
# (at your option) any later version.                                      #
#                                                                          #
# IPFire is distributed in the hope that it will be useful,                #
# but WITHOUT ANY WARRANTY; without even the implied warranty of           #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the            #
# GNU General Public License for more details.                             #
#                                                                          #
# You should have received a copy of the GNU General Public License        #
# along with IPFire; if not, write to the Free Software                    #
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307 USA #
#                                                                          #
# Copyright (C) 2026 IPFire-Team <info@ipfire.org>.                        #
#                                                                          #
############################################################################
#
. /opt/pakfire/lib/functions.sh
/usr/local/bin/backupctrl exclude >/dev/null 2>&1

core=208

exit_with_error() {
	# Set last succesfull installed core.
	echo $(($core-1)) > /opt/pakfire/db/core/mine
	# force fsck at next boot, this may fix free space on xfs
	touch /forcefsck
	# don't start pakfire again at error
	killall -KILL pak_update
	/usr/bin/logger -p syslog.emerg -t ipfire \
		"core-update-${core}: $1"
	exit $2
}

# Remove old core updates from pakfire cache to save space...
for (( i=1; i<=$core; i++ )); do
	rm -f /var/cache/pakfire/core-upgrade-*-$i.ipfire
done

KVER="@KERNEL_RELEASE@"

# Backup uEnv.txt if exist
if [ -e /boot/uEnv.txt ]; then
	cp -vf /boot/uEnv.txt /boot/uEnv.txt.org
fi

# Do some sanity checks prior to the kernel update
case $(uname -r) in
	*-ipfire*)
		# Ok.
		;;
	*)
		exit_with_error "ERROR cannot update. No IPFire Kernel." 1
		;;
esac

# Check diskspace on root and size of boot
ROOTSPACE=$( df / -Pk | sed "s| * | |g" | cut -d" " -f4 | tail -n 1 )
if [ $ROOTSPACE -lt 200000 ]; then
	exit_with_error "ERROR cannot update because not enough free space on root." 2
fi
BOOTSIZE=$( df /boot -Pk | sed "s| * | |g" | cut -d" " -f2 | tail -n 1 )
if [ $BOOTSIZE -lt 100000 ]; then
	exit_with_error "ERROR cannot update. BOOT partition is to small." 3
fi

# Stop services

# The daemon that regenerated the GRUB configuration has been replaced by a plugin of snapper
if [ -x /etc/init.d/grub-btrfsd ]; then
	/etc/init.d/grub-btrfsd stop
fi

# Remove the old kernel
rm -rvf \
	/boot/System.map-* \
	/boot/config-* \
	/boot/ipfirerd-* \
	/boot/initramfs-* \
	/boot/vmlinuz-* \
	/boot/uImage-* \
	/boot/zImage-* \
	/boot/uInit-* \
	/boot/dtb-* \
	/lib/modules

# Remove files
# Remove the old addon dbus from pakfire cache and rootfiles directories
rm -rvf \
	/var/cache/pakfire/dbus-*.ipfire \
	/opt/pakfire/db/rootfiles/dbus

# Remove Python 3.10 which has been replaced by Python 3.14
rm -rvf \
	/usr/bin/2to3-3.10 \
	/usr/bin/idle3.10 \
	/usr/bin/pip3.10 \
	/usr/bin/pydoc3.10 \
	/usr/bin/python3.10 \
	/usr/bin/python3.10-config \
	/usr/include/python3.10 \
	/usr/lib/libpython3.10.so* \
	/usr/lib/python3.10 \
	/usr/lib/pkgconfig/python-3.10*.pc

# The tools of libatasmart have moved
rm -rvf \
	/usr/sbin/skdump \
	/usr/sbin/sktest

# Remove files that are not used any more by the web user interface
rm -rvf \
	/srv/web/ipfire/html/blob.gif \
	/srv/web/ipfire/html/images/add.gif \
	/srv/web/ipfire/html/images/addblue.gif \
	/srv/web/ipfire/html/images/addgreen.gif \
	/srv/web/ipfire/html/images/address-book-new.png \
	/srv/web/ipfire/html/images/apple.png \
	/srv/web/ipfire/html/images/application-certificate.png \
	/srv/web/ipfire/html/images/application-x-executable.png \
	/srv/web/ipfire/html/images/applications-accessories.png \
	/srv/web/ipfire/html/images/applications-development.png \
	/srv/web/ipfire/html/images/applications-games.png \
	/srv/web/ipfire/html/images/applications-graphics.png \
	/srv/web/ipfire/html/images/applications-internet.png \
	/srv/web/ipfire/html/images/applications-multimedia.png \
	/srv/web/ipfire/html/images/applications-office.png \
	/srv/web/ipfire/html/images/applications-other.png \
	/srv/web/ipfire/html/images/applications-system.png \
	/srv/web/ipfire/html/images/appointment-new.png \
	/srv/web/ipfire/html/images/audio-volume-high-red.png \
	/srv/web/ipfire/html/images/audio-volume-high.png \
	/srv/web/ipfire/html/images/audio-volume-low-red.png \
	/srv/web/ipfire/html/images/audio-volume-low.png \
	/srv/web/ipfire/html/images/audio-x-generic-red.png \
	/srv/web/ipfire/html/images/audio-x-generic.png \
	/srv/web/ipfire/html/images/back.png \
	/srv/web/ipfire/html/images/background.gif \
	/srv/web/ipfire/html/images/bookmark-new.png \
	/srv/web/ipfire/html/images/clock.gif \
	/srv/web/ipfire/html/images/computer.png \
	/srv/web/ipfire/html/images/delete.gif \
	/srv/web/ipfire/html/images/dialog-error.png \
	/srv/web/ipfire/html/images/dialog-information.png \
	/srv/web/ipfire/html/images/dialog-warning.png \
	/srv/web/ipfire/html/images/dns_link.png \
	/srv/web/ipfire/html/images/document-new.png \
	/srv/web/ipfire/html/images/document-open.png \
	/srv/web/ipfire/html/images/document-print-preview.png \
	/srv/web/ipfire/html/images/document-print.png \
	/srv/web/ipfire/html/images/document-properties.png \
	/srv/web/ipfire/html/images/document-save-as.png \
	/srv/web/ipfire/html/images/document-save.png \
	/srv/web/ipfire/html/images/down.gif \
	/srv/web/ipfire/html/images/drive-harddisk.png \
	/srv/web/ipfire/html/images/drive-optical.png \
	/srv/web/ipfire/html/images/drive-removable-media.png \
	/srv/web/ipfire/html/images/edit-find.png \
	/srv/web/ipfire/html/images/edit-redo.png \
	/srv/web/ipfire/html/images/edit.gif \
	/srv/web/ipfire/html/images/floppy.gif \
	/srv/web/ipfire/html/images/folder-drag-accept.png \
	/srv/web/ipfire/html/images/folder-new.png \
	/srv/web/ipfire/html/images/folder-open.png \
	/srv/web/ipfire/html/images/folder-remote.png \
	/srv/web/ipfire/html/images/folder-saved-search.png \
	/srv/web/ipfire/html/images/folder-visiting.png \
	/srv/web/ipfire/html/images/folder.png \
	/srv/web/ipfire/html/images/format-indent-less.png \
	/srv/web/ipfire/html/images/format-indent-more.png \
	/srv/web/ipfire/html/images/format-justify-center.png \
	/srv/web/ipfire/html/images/format-justify-fill.png \
	/srv/web/ipfire/html/images/format-justify-left.png \
	/srv/web/ipfire/html/images/format-justify-right.png \
	/srv/web/ipfire/html/images/forward.gif \
	/srv/web/ipfire/html/images/go-bottom.png \
	/srv/web/ipfire/html/images/go-down.png \
	/srv/web/ipfire/html/images/go-first.png \
	/srv/web/ipfire/html/images/go-home.png \
	/srv/web/ipfire/html/images/go-jump.png \
	/srv/web/ipfire/html/images/go-last.png \
	/srv/web/ipfire/html/images/go-next.png \
	/srv/web/ipfire/html/images/go-previous.png \
	/srv/web/ipfire/html/images/go-top.png \
	/srv/web/ipfire/html/images/go-up.png \
	/srv/web/ipfire/html/images/help-browser.png \
	/srv/web/ipfire/html/images/help.gif \
	/srv/web/ipfire/html/images/image-loading.png \
	/srv/web/ipfire/html/images/image-missing.png \
	/srv/web/ipfire/html/images/image-x-generic.png \
	/srv/web/ipfire/html/images/indicator.gif \
	/srv/web/ipfire/html/images/info.gif \
	/srv/web/ipfire/html/images/input-gaming.png \
	/srv/web/ipfire/html/images/input-keyboard.png \
	/srv/web/ipfire/html/images/input-mouse.png \
	/srv/web/ipfire/html/images/internet-group-chat.png \
	/srv/web/ipfire/html/images/internet-mail.png \
	/srv/web/ipfire/html/images/internet-news-reader.png \
	/srv/web/ipfire/html/images/internet-web-browser.png \
	/srv/web/ipfire/html/images/list-add.png \
	/srv/web/ipfire/html/images/list-remove.png \
	/srv/web/ipfire/html/images/mail-attachment.png \
	/srv/web/ipfire/html/images/mail-forward.png \
	/srv/web/ipfire/html/images/mail-mark-junk.png \
	/srv/web/ipfire/html/images/mail-mark-not-junk.png \
	/srv/web/ipfire/html/images/mail-message-new.png \
	/srv/web/ipfire/html/images/mail-reply-all.png \
	/srv/web/ipfire/html/images/mail-reply-sender.png \
	/srv/web/ipfire/html/images/mail-send-receive.png \
	/srv/web/ipfire/html/images/media-flash.png \
	/srv/web/ipfire/html/images/media-floppy.png \
	/srv/web/ipfire/html/images/media-optical.png \
	/srv/web/ipfire/html/images/media-playback-start-all.png \
	/srv/web/ipfire/html/images/media-playback-start.png \
	/srv/web/ipfire/html/images/media-playback-stop.png \
	/srv/web/ipfire/html/images/media-repeat.png \
	/srv/web/ipfire/html/images/media-resume.png \
	/srv/web/ipfire/html/images/media-shuffle.png \
	/srv/web/ipfire/html/images/media-skip-backward.png \
	/srv/web/ipfire/html/images/media-skip-forward.png \
	/srv/web/ipfire/html/images/network-error.png \
	/srv/web/ipfire/html/images/network-idle.png \
	/srv/web/ipfire/html/images/network-offline.png \
	/srv/web/ipfire/html/images/network-receive.png \
	/srv/web/ipfire/html/images/network-server.png \
	/srv/web/ipfire/html/images/network-transmit-receive.png \
	/srv/web/ipfire/html/images/network-transmit.png \
	/srv/web/ipfire/html/images/network-wired.png \
	/srv/web/ipfire/html/images/network-wireless-encrypted.png \
	/srv/web/ipfire/html/images/network-wireless.png \
	/srv/web/ipfire/html/images/network-workgroup.png \
	/srv/web/ipfire/html/images/network.png \
	/srv/web/ipfire/html/images/null.gif \
	/srv/web/ipfire/html/images/off.gif \
	/srv/web/ipfire/html/images/on.gif \
	/srv/web/ipfire/html/images/openvpn.gif \
	/srv/web/ipfire/html/images/openvpn.png \
	/srv/web/ipfire/html/images/openvpn_encrypted.png \
	/srv/web/ipfire/html/images/package-x-generic.png \
	/srv/web/ipfire/html/images/printer-error.png \
	/srv/web/ipfire/html/images/printer.png \
	/srv/web/ipfire/html/images/process-stop.png \
	/srv/web/ipfire/html/images/process-working.png \
	/srv/web/ipfire/html/images/qr-code.png \
	/srv/web/ipfire/html/images/qr-code.svg \
	/srv/web/ipfire/html/images/reload.gif \
	/srv/web/ipfire/html/images/start-here.png \
	/srv/web/ipfire/html/images/stock_down-16.png \
	/srv/web/ipfire/html/images/stock_ok.png \
	/srv/web/ipfire/html/images/stock_stop.png \
	/srv/web/ipfire/html/images/stock_up-16.png \
	/srv/web/ipfire/html/images/system-file-manager.png \
	/srv/web/ipfire/html/images/system-installer.png \
	/srv/web/ipfire/html/images/system-lock-screen.png \
	/srv/web/ipfire/html/images/system-log-out.png \
	/srv/web/ipfire/html/images/system-search.png \
	/srv/web/ipfire/html/images/system-shutdown.png \
	/srv/web/ipfire/html/images/system-software-update.png \
	/srv/web/ipfire/html/images/system-users.png \
	/srv/web/ipfire/html/images/tab-new.png \
	/srv/web/ipfire/html/images/table-header.gif \
	/srv/web/ipfire/html/images/text-html.png \
	/srv/web/ipfire/html/images/text-x-generic-template.png \
	/srv/web/ipfire/html/images/text-x-generic.png \
	/srv/web/ipfire/html/images/text-x-script.png \
	/srv/web/ipfire/html/images/tux.png \
	/srv/web/ipfire/html/images/up.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-globe.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-gr.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-led-blue.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-led-gray.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-led-green.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-led-red.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-led-yellow.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-rd.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-adobe.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-apple.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-avast.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-avg.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-avira.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-kaspersky.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-linux.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-microsoft.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-symantec.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-trendmicro.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-unknown.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-src-windows.gif \
	/srv/web/ipfire/html/images/updbooster/updxl-yl.gif \
	/srv/web/ipfire/html/images/urlfilter/1x1.gif \
	/srv/web/ipfire/html/images/urlfilter/bg_cool_tux.jpg \
	/srv/web/ipfire/html/images/urlfilter/bgcool.gif \
	/srv/web/ipfire/html/images/urlfilter/copy.gif \
	/srv/web/ipfire/html/images/urlfilter/gmg_tux_ip_fire.gif \
	/srv/web/ipfire/html/images/urlfilter/led-green.gif \
	/srv/web/ipfire/html/images/urlfilter/led-red.gif \
	/srv/web/ipfire/html/images/user-home.png \
	/srv/web/ipfire/html/images/user-multiple.png \
	/srv/web/ipfire/html/images/user-option-add.png \
	/srv/web/ipfire/html/images/user-option-remove.png \
	/srv/web/ipfire/html/images/user-trash-full.png \
	/srv/web/ipfire/html/images/user-trash.png \
	/srv/web/ipfire/html/images/utilities-system-monitor.png \
	/srv/web/ipfire/html/images/utilities-terminal.png \
	/srv/web/ipfire/html/images/view-fullscreen.png \
	/srv/web/ipfire/html/images/view-refresh.png \
	/srv/web/ipfire/html/images/wakeup.gif \
	/srv/web/ipfire/html/images/window-new.png \
	/srv/web/ipfire/html/images/wio/back.png \
	/srv/web/ipfire/html/images/wio/fqdn.png \
	/srv/web/ipfire/html/images/wio/ip.png \
	/srv/web/ipfire/html/include/jquery.js \
	/srv/web/ipfire/html/include/pakfire.js \
	/srv/web/ipfire/html/include/rrdimage.js \
	/srv/web/ipfire/html/include/zoneconf.js \
	/srv/web/ipfire/html/themes/ipfire/include/colors.txt \
	/srv/web/ipfire/html/themes/ipfire/include/css/style.css \
	/srv/web/ipfire/html/themes/ipfire/include/fonts/Prompt-Bold.ttf \
	/srv/web/ipfire/html/themes/ipfire/include/fonts/Prompt-Medium.ttf \
	/srv/web/ipfire/html/themes/ipfire/include/fonts/Prompt-Regular.ttf \
	/srv/web/ipfire/html/themes/ipfire/include/js/refreshInetInfo.js \
	/usr/sbin/convert-snort

# Remove the directories if nothing else is left in them
for dir in \
	/srv/web/ipfire/html/themes/ipfire/include/css \
	/srv/web/ipfire/html/themes/ipfire/include/js \
	/srv/web/ipfire/html/themes/ipfire/include \
	/srv/web/ipfire/html/images/updbooster \
	/srv/web/ipfire/html/themes/ipfire \
	/srv/web/ipfire/html/themes \
	/srv/web/ipfire/html/include; do
	rmdir -v "${dir}" 2>/dev/null
done

# Removed firmware files
rm -vrf \
	/lib/firmware/sdca/1fa/1028/cs42l45_v20260917.bin \
	/lib/firmware/sdca/1fa/1028/cs42l45_v20260930.bin \
	/lib/firmware/sdca/1fa/1028/cs42l49_v20260921.bin

# Remove duplicate old openvpn-authenticator from /var/ipfire
rm -vrf \
	/var/ipfire/ovpn/openvpn-authenticator

# Extract files
extract_files

# Apply all migrations
/usr/local/bin/migrate

# update linker config
ldconfig

# Restart init to use the new libc
telinit u

# Migrate systems that have been installed with the old BTRFS layout when they
# are being started the next time
if grep -q -E '^[^#]*[[:space:]]btrfs[[:space:]].*subvol=@(root|cache|backups|lib|logs|mails|tmp)([,[:space:]]|$)' /etc/fstab; then
	touch /.btrfs-migrate
fi

# Remove the libraries of GCC that we do not build any more
rm -rvf \
	/usr/lib/libasan.so.8 \
	/usr/lib/libasan.so.8.0.0 \
	/usr/lib/libcc1.so.0 \
	/usr/lib/libcc1.so.0.0.0 \
	/usr/lib/libhwasan_preinit.o \
	/usr/lib/libhwasan.so.0 \
	/usr/lib/libhwasan.so.0.0.0 \
	/usr/lib/libitm.so.1 \
	/usr/lib/libitm.so.1.0.0 \
	/usr/lib/liblsan_preinit.o \
	/usr/lib/liblsan.so.0 \
	/usr/lib/liblsan.so.0.0.0 \
	/usr/lib/libssp.so.0 \
	/usr/lib/libssp.so.0.0.0 \
	/usr/lib/libstdc++.so.6.0.35 \
	/usr/lib/libtsan_preinit.o \
	/usr/lib/libtsan.so.2 \
	/usr/lib/libtsan.so.2.0.0 \
	/usr/lib/libubsan.so.1 \
	/usr/lib/libubsan.so.1.0.0

# Remove the daemon that regenerated the GRUB configuration when snapshots were created, which is
# a plugin of snapper now, and the files of dracut that are not required any more
rm -rvf \
	/etc/rc.d/init.d/grub-btrfsd \
	/etc/rc.d/rc0.d/K01grub-btrfsd \
	/etc/rc.d/rc3.d/S99grub-btrfsd \
	/etc/rc.d/rc6.d/K01grub-btrfsd \
	/usr/bin/grub-btrfsd \
	/usr/lib/dracut/modules.d/77initqueue/dracut-initqueue.service \
	/usr/lib/dracut/modules.d/77initqueue/dracut-initqueue.service.8.adoc \
	/usr/lib/dracut/modules.d/77initqueue/dracut-initqueue.sh

# Filesytem cleanup
/usr/local/bin/filesystem-cleanup

# Apply SSH configuration
/usr/local/bin/sshctrl

# Restart the gnupg background services
gpgconf --kill all

# Start services

# Regenerate the DHCP configuration because the event handlers have changed
# (this restarts the DHCP server if enabled)
sudo -u nobody /srv/web/ipfire/cgi-bin/dhcp.cgi </dev/null >/dev/null

# Migrate the leases database, remove any stale leases and truncate the WAL
/usr/sbin/dhcp-lease cleanup

# Restart the DNS resolver to load the new configuration
/etc/init.d/knot-resolver restart

# Rebuild the firewall rules so that empty groups do not match everything
/etc/init.d/firewall restart

# Restart the OpenVPN Roadwarrior server so that it writes its status in the
# "version 3" format
/etc/init.d/openvpn-rw restart

# Restart Apache
/etc/init.d/apache restart

# Build initial ramdisks
dracut --regenerate-all --force
case "$(uname -m)" in
	aarch64)
		mkimage -A arm64 -T ramdisk -C lzma -d /boot/initramfs-${KVER}.img /boot/uInit-${KVER}
		# dont remove initramfs because grub need this to boot.
		;;
esac

# Update kernel version in uEnv.txt
if [ -e /boot/uEnv.txt ]; then
	sed -i -e "s/KVER=.*/KVER=${KVER}/g" /boot/uEnv.txt
fi

# Call user update script (needed for some ARM boards)
if [ -e /boot/pakfire-kernel-update ]; then
	/boot/pakfire-kernel-update ${KVER}
fi

# This update needs a reboot...
touch /var/run/need_reboot

# Finish
/etc/init.d/fireinfo start
sendprofile

# Update grub config to display new core version (this also installs the bootloader
# again, which has to match the modules that have just been installed, and systems
# with the old BTRFS layout do it once more when they have been migrated)
if [ -e /boot/grub/grub.cfg ]; then
	/usr/bin/install-bootloader
fi

sync

# Don't report the exitcode last command
exit 0
