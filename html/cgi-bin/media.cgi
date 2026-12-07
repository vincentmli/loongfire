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

# Read the usage of all filesystems
my @filesystems = ();

open(DF, "/bin/df -PT -B 1 -x rootfs|");
while (<DF>) {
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
close(DF);

&Header::showhttpheaders();
&Header::openpage(_('Storage'), 1, '');
&Header::openbigbox('100%', 'left');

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

&Header::closebigbox();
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
	return 0 if ($fs->{'type'} =~ m/^(devtmpfs|ramfs|tmpfs)$/);

	return 1;
}

# Shows a table with the usage of all filesystems
sub disk_usage() {
	&Header::openbox('100%', 'center', _('Disk Usage'));

	print <<END;
<table width='95%' cellspacing='5'>
<tr>
	<td align='center' class='boldbase'><b>@{[ _('Device') ]}</b></td>
	<td align='center' class='boldbase'><b>@{[ _('Mounted On') ]}</b></td>
	<td align='center' class='boldbase'><b>@{[ _('Size') ]}</b></td>
	<td align='center' class='boldbase'><b>@{[ _('Used') ]}</b></td>
	<td align='center' class='boldbase'><b>@{[ _('Free') ]}</b></td>
	<td align='left' class='boldbase' colspan='2'><b>@{[ _('Percentage') ]}</b></td>
</tr>
END

	foreach my $fs (@filesystems) {
		# Format the sizes
		my $size = &General::format_bytes($fs->{'size'});
		my $used = &General::format_bytes($fs->{'used'});
		my $free = &General::format_bytes($fs->{'free'});

		print <<END;
<tr>
	<td align='center'>$fs->{'device'}</td>
	<td align='center'>$fs->{'mount'}</td>
	<td align='center'>$size</td>
	<td align='center'>$used</td>
	<td align='center'>$free</td>
	<td align='left'>
END

		&percentbar($fs->{'percent'});

		print <<END;
	</td>
	<td align='left'>$fs->{'percent'}</td>
</tr>
END
	}

	print "</table>\n";

	&Header::closebox();
}

sub percentbar
{
  my $percent = $_[0];
  my $fg = '#a0a0a0';
  my $bg = '#e2e2e2';

  if ($percent =~ m/^(\d+)%$/ )
  {
    print <<END
<table width='100' border='1' cellspacing='0' cellpadding='0' style='border-width:1px;border-style:solid;border-color:$fg;width:100px;height:10px;'>
<tr>
END
;
    if ($percent eq "100%") {
      print "<td width='100%' bgcolor='$fg' style='background-color:$fg;border-style:solid;border-width:1px;border-color:$bg'>"
    } elsif ($percent eq "0%") {
      print "<td width='100%' bgcolor='$bg' style='background-color:$bg;border-style:solid;border-width:1px;border-color:$bg'>"
    } else {
      print "<td width='$percent' bgcolor='$fg' style='background-color:$fg;border-style:solid;border-width:1px;border-color:$bg'></td><td width='" . (100-$1) . "%' bgcolor='$bg' style='background-color:$bg;border-style:solid;border-width:1px;border-color:$bg'>"
    }
    print <<END
<img src='/images/null.gif' width='1' height='1' alt='' /></td></tr></table>
END
;
  }
}
