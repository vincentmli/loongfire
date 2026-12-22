#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2022  IPFire Team  <info@ipfire.org>                     #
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

use strict;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/graphs.pl";
require "${General::swroot}/disk-functions.pl";

use UI::Table;

# Read the usage of all filesystems
my @filesystems = ();

foreach (&General::system_output({ stderr => 0 }, "/bin/df", "-PT", "-B", "1", "-x", "rootfs")) {
	next if ($_ =~ m/^Filesystem/);

	my ($device, $type, $size, $used, $free, $percent, $mount) = split;

	push(@filesystems, {
		"device"  => $device,
		"type"    => $type,
		"size"    => $size,
		"used"    => $used,
		"free"    => $free,
		"percent" => $percent,
		"mount"   => $mount,
	});
}

&Header::showhttpheaders();
&Header::openpage(_('Storage'), 1, '');

# Show a section for each disk
foreach my $disk (&Disk::list()) {
	&Graphs::section($disk->{'name'},
		{ graph => "DiskIO",          object => $disk->{'object'} },
		{ graph => "DiskTemperature", object => $disk->{'object'} },

		# Details
		{ graph => "DiskData",        object => $disk->{'object'}, detail => 1 },
		{ graph => "DiskErrors",      object => $disk->{'object'}, detail => 1 },
		{ graph => "DiskWear",        object => $disk->{'object'}, detail => 1 },
		{ graph => "DiskPowerOnTime", object => $disk->{'object'}, detail => 1 },
		{ graph => "DiskPowerCycles", object => $disk->{'object'}, detail => 1 },
	);
}

# Show the usage of all filesystems
&Graphs::section(_('Filesystems'),
	(map {
		my $mount = $_->{'mount'};

		(
			{
				title  => sprintf(_('Usage of %s'), $mount),
				graph  => "FilesystemUsage",
				object => &filesystem_object($mount),
			},
			{
				title  => sprintf(_('Inodes of %s'), $mount),
				graph  => "FilesystemInodes",
				object => &filesystem_object($mount),
				detail => 1,
			},
		)
	} grep { &has_graphs($_) } @filesystems),

	\&disk_usage,
);

&Header::closepage();

# Returns the object that telemetryd uses for a mountpoint
#
# This is what systemd does to name its mount units: The leading slash is
# being removed and all others become dashes. The root filesystem is "root".
sub filesystem_object($) {
	my $mount = shift;

	$mount =~ s/^\/+//;
	$mount =~ s/\/+$//;
	$mount =~ s/\/+/-/g;

	return $mount || "root";
}

# Returns true if telemetryd collects data for this filesystem
#
# Like telemetryd, this skips anything that is not backed by a device, and
# ramdisks like /var/lock which have been mounted with a path as source.
sub has_graphs($) {
	my $fs = shift;

	return 0 unless ($fs->{'device'} =~ m/^\//);
	return 0 if (&General::is_one_of($fs->{'type'}, "devtmpfs", "ramfs", "tmpfs"));

	return 1;
}

# Shows a table with the usage of all filesystems
sub disk_usage() {
	&Header::openbox('100%', 'center', _('Disk Usage'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Device'), align => "center" },
			{ title => _('Mounted On'), align => "center" },
			{ title => _('Size'), align => "center" },
			{ title => _('Used'), align => "center" },
			{ title => _('Free'), align => "center" },
			{ title => _('Percentage'), align => "left", header_span => 2, html => 1 },
			{ },
		],
	);

	foreach my $fs (@filesystems) {
		$table->add_row([
			$fs->{'device'},
			$fs->{'mount'},
			&General::format_bytes($fs->{'size'}),
			&General::format_bytes($fs->{'used'}),
			&General::format_bytes($fs->{'free'}),
			&Header::percentbar($fs->{'percent'}) // "",
			$fs->{'percent'},
		]);
	}

	print $table->render();

	&Header::closebox();
}
