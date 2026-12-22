#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2023  IPFire Team  <info@ipfire.org>                          #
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
require "${General::swroot}/filesystem-functions.pl";

use UI::Table;
use UI::Validate;

my %extrahdsettings = ();
my $errormessage = "";

# Hash to store the configured drives.
my %configured_drives;

# Array which contains the valid mount directories.
# Only mounting to subdirectories inside them is allowed.
my @valid_mount_dirs = (
	"/data",
	"/media",
	"/mnt",
);

# Gather the details of all volumes.
my %volumes = &Filesystem::volumes_status(
	"devices" => "all",
	"uuids" => "True"
);

# Grab the labels of all file systems.
my %labels = &General::block_device_labels();

# The config file which contains the configured devices.
my $devicefile = "/var/ipfire/extrahd/devices";

&Header::showhttpheaders();

### Values that have to be initialized
$extrahdsettings{'PATH'} = '';
$extrahdsettings{'FS'} = '';
$extrahdsettings{'DEVICE'} = '';
$extrahdsettings{'ACTION'} = '';
$extrahdsettings{'UUID'} = '';

&Header::getcgihash(\%extrahdsettings);

&Header::openpage('ExtraHD', 1, '');

############################################################################################################################
############################################################################################################################

#
## Add a new device.
#
if ($extrahdsettings{'ACTION'} eq _('Add')) {
	my @errors = &UI::Validate::check(\%extrahdsettings, [
		# A mount path must be given
		"PATH" => { required => 1, message => "@{[ _('No Mount Point Given') ]}." },

		# The UUID must belong to a known device
		"UUID" => { type => "one_of", choices => [ grep { defined } map { $volumes{$_}{'uuid'} } keys %volumes ], required => 1,
			message => _('Invalid Input') },

		# The file system type
		"FS"   => { type => "one_of", choices => [ "auto" ], required => 1, message => _('Invalid Input') },
	]);

	if (@errors) {
		$errormessage = $errors[0];

	# Check if a valid mount path has been choosen.
	} elsif(not &is_valid_dir("$extrahdsettings{'PATH'}")) {
		$errormessage = sprintf(_('You can\'t mount %s to %s, because it is outside the allowed mount path.'), &Header::escape($extrahdsettings{'DEVICE'}), &Header::escape($extrahdsettings{'PATH'}));
		&UI::Validate::mark("PATH");

	# Check if the given path allready is mounted somewhere.
	} elsif(&is_mounted("$extrahdsettings{'PATH'}")) {
		$errormessage = sprintf(_('You can\'t mount %s to %s, because there is already a device mounted.'), &Header::escape($extrahdsettings{'DEVICE'}), &Header::escape($extrahdsettings{'PATH'}));
		&UI::Validate::mark("PATH");
	}

	# Check against may previously configured drives.
	unless ($errormessage) {
		# Read the device file.
		-e $devicefile or die "Unable to read $devicefile";
		my @devices = &General::read_file($devicefile, { keep_newlines => 1 });

		# Loop through the entries line-by-line.
		foreach my $entry (sort @devices) {
			# Split the line into pieces and assign nice variables.
			my ($uuid, $fs, $path) = split( /\;/, $entry );

			# Remove tailing UUID= from uuid string.
			$uuid =~ s{^UUID=}{};

			# Check if the path is allready used.
			if ( "$extrahdsettings{'PATH'}" eq "$path" ) {
				$errormessage = sprintf(_('You can\'t mount %s to %s, because there is already a device mounted.'), &Header::escape($extrahdsettings{'DEVICE'}), &Header::escape($extrahdsettings{'PATH'}));
				&UI::Validate::mark("PATH");
			}

			# Check if the uuid is allready used.
			if ("$extrahdsettings{'UUID'}" eq "$uuid") {
				$errormessage = &Header::escape($extrahdsettings{'DEVICE'}) . " is allready mounted.";
			}
		}
	}

	# Go further if there was no error message.
	unless($errormessage) {
		# Append the config line to the device file.
		&General::append_file($devicefile, "UUID=$extrahdsettings{'UUID'};$extrahdsettings{'FS'};$extrahdsettings{'PATH'};\n")
			or die "Unable to write $devicefile";

		# Call helper binary to mount the device.
		&General::system("/usr/local/bin/extrahdctrl", "mount", "$extrahdsettings{'PATH'}");
	}
	
#
# Remove an existing one.
#
} elsif ($extrahdsettings{'ACTION'} eq _('Delete'))  {
	# Call helper binary to unmount the device.
	unless(&General::system("/usr/local/bin/extrahdctrl", "umount", "$extrahdsettings{'PATH'}")) {
		# Read the device file content into a temporary array.
		-e $devicefile or die "Unable to read $devicefile";
		my @tmp = &General::read_file($devicefile, { keep_newlines => 1 });

		my @lines = ();

		# Loop through the previous read file content.
		foreach my $line (sort @tmp) {
			# Split line content and assign nice variables.
			my ($uuid, $fs, $path) = split( /\;/, $line );

			# Keep the line in case it does not contain our element to delete.
			if ($path ne $extrahdsettings{'PATH'}) {
				push(@lines, $line);
			}
		}

		# Write the device file.
		&General::write_file($devicefile, @lines) or die "Unable to write $devicefile";
	} else {
		$errormessage = sprintf(_('Can\'t umount %s. Maybe the device is in use?'), &Header::escape($extrahdsettings{'PATH'}));
	}
}

&Header::errorbox($errormessage);

############################################################################################################################
############################################################################################################################

&Header::openbox('100%', 'center', _('Detected Drives'));

	# Re-read the volumes if an action has been performed.
	if ($extrahdsettings{'ACTION'}) {
		%volumes = &Filesystem::volumes_status(
			"devices" => "all",
			"uuids" => "True"
		);
	}

	# Read-in the device config file.
	-e $devicefile or die "Unable to read $devicefile";

	# Loop through the file content.
	foreach my $line (&General::read_file($devicefile, { keep_newlines => 1 })) {
		# Cut the line into pieces.
		my ($uuid, $fs, $path) = split( /\;/, $line );

		# Add the found entry to the hash of configured drives.
		$configured_drives{$uuid} = $path;
	}

	foreach my $block_device (&Filesystem::get_block_devices()) {
		my $device = "/dev/" . $block_device;

		# Grab the device details.
		my $vendor = $volumes{$device}{'vendor'} // "";
		my $model = $volumes{$device}{'model'} // "";
		my $bsize = $volumes{$device}{'size'};

		# Convert size into human-readable format.
		my $size = &General::format_bytes($bsize);

		# Show each device in its own table with its details as header
		my $table = UI::Table->new(
			columns => [
				{ title => $device, header_span => 2, class => "has-text-left" },
				{ align => "center" },
				{ title => "$vendor $model", header_span => 2, align => "center" },
				{ html => 1, align => "center" },
				{ title => _('Size') . " $size", html => 1, align => "center", class => "action" },
			],
		);

		# Grab the known partitions of the current block device.
		my @partitions = @{ $volumes{$device}{'partitions'} // [] };

		# The system disk (with the root file system or the boot files) is not shown
		next if (grep { ($volumes{$_}{'mpoint'} // "") eq "/" || ($volumes{$_}{'mpoint'} // "") =~ m{^/boot} } ($device, @partitions));

		# Check if the block device has any partitions for display.
		if (@partitions) {
			# Loop through the partitions.
			foreach my $partition (@partitions) {
				# Call function to add the row to the table.
				&print_row($table, $partition);
			}
		}

		# Also print rows for devices with an UUID.
		&print_row($table, $device) if($volumes{$device}{'uuid'});

		print $table->render();
	}

	print "<p class='has-text-centered'>@{[ _('If your device isn\'t listed here, you need to install or load the driver.<br />If you can see your device but no partitions you have to create them first.') ]}</p>\n";

&Header::closebox();

&Header::closepage();


#
# Function to add a table row with device data on the WUI.
#
sub print_row ($$) {
	my ($table, $partition) = @_;

	my $disabled;

	# Omit the partition size.
	my $bsize = $volumes{$partition}{'size'};

	# Convert into human-readable format.
	my $size = &General::format_bytes($bsize);

	# Try to omit the used filesystem.
	my $fs = $volumes{$partition}{'filesystem'};

	# Get the mountpoint.
	my $mountpoint = $volumes{$partition}{'mpoint'};

	# The name of the device without /dev/
	my $name = $partition;
	$name =~ s{^/dev/}{};

	# Generate partition string.
	my $partition_string = $partition;

	# Check if the given partition is managed by device mapper.
	if ($volumes{$partition}{'lvm_group'}) {
		# Alter the partition string to used one by the device mapper.
		$partition_string = $volumes{$partition}{'lvm_group'};
	}

	# Check if the device is part of a group.
	my $grouped_device = &is_grouped_member($partition);

	# If no mountpoint could be determined try to grab from
	# configured drives.
	unless($mountpoint) {
		my $uuid = $volumes{$partition}{'uuid'};

		# Try to obtain a possible moutpoint from configured drives.
		$mountpoint = $configured_drives{"UUID=" . $uuid} if ($uuid && $configured_drives{"UUID=" . $uuid});
	}

	# Check if the mountpoint is used as root or boot device.
	if ($mountpoint eq "/" or $mountpoint =~ "^/boot") {
		$disabled = "disabled";

	# Check if it is mounted.
	} elsif(&is_mounted($mountpoint)) {
		$disabled = "disabled";

	# Check if the device is used as swap.
	} elsif (($fs // "") eq "swap") {
		$disabled = "disabled";
		$mountpoint = "swap";
		$fs = "swap";

	# Check if the device is part of a group.
	} elsif ($grouped_device) {
		$disabled = "disabled";
		$mountpoint = $grouped_device;
		$mountpoint = $volumes{$grouped_device}{'lvm_group'} if ($volumes{$grouped_device}{'lvm_group'});
	}

	# Show the label of the file system (if it has got one) and the UUID if an UUID could be obtained.
	if ( $volumes{$partition}{'uuid'} ) {
		my $html = "<strong>UUID=" . &Header::escape($volumes{$partition}{'uuid'}) . "</strong>";

		if ( $labels{$name} ) {
			$html = "<strong>" . &Header::escape($labels{$name}) . "</strong> "
				. "<span class='has-text-muted'>UUID=" . &Header::escape($volumes{$partition}{'uuid'}) . "</span>";
		}

		$table->add_row([ { html => $html, colspan => 5 } ]);
	}

	# The form is in the last cell, the field for the mount point refers to it
	my $form = "extrahd-$name";

	# Check if the mountpoint refers to a known configured drive.
	my $configured = &is_configured($mountpoint);

	my $action = "";

	if ($configured) {
		# Check if the device is mounted properly.
		if(&is_mounted($mountpoint)) {
			$action .= &Header::icon("led-green", title => _('Mounted')) . "\n";
		} else {
			$action .= &Header::icon("led-red", title => _('Not mounted')) . "\n";
		}

		$action .= &Header::action_button(
			action => _('Delete'),
			image  => "delete",
			hidden => {
				"DEVICE" => $partition_string,
				"UUID"   => $volumes{$partition}{'uuid'},
				"PATH"   => $mountpoint,
			},
		);
	} else {
		unless($disabled) {
			$action .= &Header::icon("led-gray", title => _('Not configured')) . "\n";

			$action .= &Header::action_button(
				action => _('Add'),
				image  => "add",
				id     => $form,
				hidden => {
					"DEVICE" => $partition_string,
					"UUID"   => $volumes{$partition}{'uuid'},
					"FS"     => "auto",
				},
			);
		}
	}

	# After an error the mount point that has been entered is shown again
	my $value = $mountpoint;
	my $submitted = 0;

	if ($errormessage && !$configured && ($extrahdsettings{'ACTION'} eq _('Add'))
			&& ($extrahdsettings{'UUID'} eq ($volumes{$partition}{'uuid'} // ""))) {
		$value = $extrahdsettings{'PATH'};
		$submitted = 1;
	}

	# Configured drives send their mount point in a hidden field
	my $path = "<input type='text' name='PATH' value='@{[ &Header::escape($value) ]}'";
	$path .= " form='" . &Header::escape($form) . "'" unless ($configured);
	$path .= " $disabled" if ($disabled);
	$path .= " class='is-invalid' aria-invalid='true'" if (&UI::Validate::invalid("PATH") && $submitted);
	$path .= " />";

	$table->add_row([
		$partition_string,
		_('Size') . " $size",
		$fs,
		$path,
		$action,
	]);
}

#
## Returns "True" in case a given path is a known mountpoint.
#
sub is_mounted ($) {
	my ($mpoint) = @_;

	return unless(defined($mpoint) && length($mpoint));

	foreach my $device (keys %volumes) {
		# Return "True" if the requested mountpoint is known and
		# therefore mounted.
		return 1 if(($volumes{$device}{'mpoint'} // "") eq $mpoint);
	}
}

#
## Returns "True" if a given mountpoint is a subdirectory of one
## of the directories specified by the valid_mount_dirs array abouve.
#
sub is_valid_dir ($) {
	my ($mpoint) = @_;

	# Do not allow "/mnt" or "/media" as mount points.
	return if($mpoint eq "/mnt");
	return if($mpoint eq "/media");

	# The mount point must be an absolute path and must not contain
	# any characters which would break the configuration file.
	return unless($mpoint =~ m/^\/[^;\r\n]+\z/);

	# Do not allow to leave the allowed directories.
	return if($mpoint =~ m/(^|\/)\.\.?(\/|\z)/);

	# Split the given mountpoint into pieces and store them
	# in a temporay array.
	my @tmp = split("/", $mpoint);

	# Exit and return nothing if the temporary array is empty.
	return unless(@tmp);

	# Build the root path based on the given mount point.
	my $root_path = "/" . @tmp[1];

	# Check if the root path is valid.
	return 1 if(grep { $_ eq $root_path } @valid_mount_dirs);
}

#
## Returns "True" if a drive is a configured one.
#
sub is_configured ($) {
	my ($path) = @_;

	# Loop through the hash of configured drives.
	foreach my $uuid (keys %configured_drives) {
	       return 1 if($configured_drives{$uuid} eq "$path");
	}
}

#
## Returns the name of the grouped device (RAID), if a given device is a member of it.
#
sub is_grouped_member ($) {
	my ($device) = @_;

	# Loop through the volumes which have members.
	foreach my $dev (keys %volumes) {
		next unless ($volumes{$dev}{'mdraid_members'});

		# Check if the given device is part of the members.
		foreach my $member (@{ $volumes{$dev}{'mdraid_members'} }) {
			return $dev if ($member eq $device);
		}
	}
}
