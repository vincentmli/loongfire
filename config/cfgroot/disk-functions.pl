#!/usr/bin/perl -w
############################################################################
#                                                                          #
# This file is part of the IPFire Firewall.                                #
#                                                                          #
# IPFire is free software; you can redistribute it and/or modify           #
# it under the terms of the GNU General Public License as published by     #
# the Free Software Foundation; either version 2 of the License, or        #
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
# Copyright (C) 2026 IPFire Team <info@ipfire.org>                         #
#                                                                          #
############################################################################

use strict;

package Disk;

# Include required functions
require "/var/ipfire/general-functions.pl";
require "${General::swroot}/header.pl";

# Returns an array with all block devices that could be disk
sub scan() {
	my @devices;

	# Open /sys/block and read all entries
	opendir(my $dh, "/sys/block") or die "Cannot open /sys/block: $!";
	@devices = grep { /^sd|^mmcblk|^nvme|^xvd|^vd|^md/ } readdir($dh);
	closedir($dh);

	return @devices;
}

# Fetches a specific property of a disk
sub get_property($$) {
	my $device = shift;
	my $property = shift;

	my @output = &General::system_output(
		"udevadm", "info", "--query=property", "--name=${device}"
	);

	# Search for the property
	foreach (@output) {
		if (/^(.+)=(.+)$/) {
			return $2 if ($property eq $1);
		}
	}

	return undef;
}

# Returns a list of all disks with their name and the object that
# telemetryd uses for them
sub list() {
	my @disks = ();

	foreach my $disk (sort &scan()) {
		my $vendor = &get_property($disk, "ID_VENDOR");
		my $model  = &get_property($disk, "ID_MODEL");
		my $path   = &get_property($disk, "DEVNAME");
		my $serial = &get_property($disk, "ID_SERIAL");

		# Skip any disks that don't have a serial
		next unless ($serial);

		my $name = "";

		if ($vendor && $model) {
			$name = "${vendor} - ${model} (${path})";
		} elsif ($model) {
			$name = "${model} (${path})";
		} else {
			$name = $path;
		}

		push(@disks, {
			"name"   => $name,
			"object" => $serial,
		});
	}

	return @disks;
}

1;
