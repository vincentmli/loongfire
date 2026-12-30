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

use UI::Form;
use UI::Table;
use UI::Validate;

my %extrahdsettings = ();
my $errormessage = "";
my $message = "";

# Disk initialization confirmation state.
my $show_confirm = 0;
my $confirm_disk;
my $confirm_filesystem = "ext4";

# File systems a disk may be initialized with. The first one is the default.
my @supported_filesystems = ("ext4", "btrfs");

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
$extrahdsettings{'DISK_SERIAL'} = '';
$extrahdsettings{'DISK_FS'} = 'ext4';
$extrahdsettings{'CONFIRM'} = '';

&Header::getcgihash(\%extrahdsettings);

&Header::openpage('ExtraHD', 1, '');

# Load the currently configured drives before any action is processed.
&load_configured_drives();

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

#
# Initialize a disk (partition and format it with ext4).
#
} elsif ($extrahdsettings{'ACTION'} eq _('Initialize')) {
	my $serial = $extrahdsettings{'DISK_SERIAL'};
	my $filesystem = $extrahdsettings{'DISK_FS'};
	my $device = &find_disk_by_serial($serial);

	if (!defined($device)) {
		$errormessage = _('The selected disk could not be found.');
	} elsif (!&is_supported_filesystem($filesystem)) {
		$errormessage = _('Invalid filesystem selection.');
	} else {
		my $info = &disk_info($device);

		if ($info->{'system'}) {
			$errormessage = _('The system disk cannot be initialized.');
		} elsif ($info->{'active'}) {
			$errormessage = sprintf(_('The disk %s is mounted or in use and cannot be initialized.'),
				&Header::escape($device));
		} elsif ($extrahdsettings{'CONFIRM'} ne 'ERASE') {
			if ($extrahdsettings{'CONFIRM'} ne '') {
				$errormessage = _('The confirmation text does not match. Type ERASE to confirm.');
				&UI::Validate::mark("CONFIRM");
			}

			$confirm_disk = $info;
			$confirm_filesystem = $filesystem;
			$show_confirm = 1;
		} else {
			# Let the privileged helper partition and format the disk.
			# This streams the progress to the browser while it runs.
			&run_disk_initialization($info, $serial, $filesystem);
			&Header::closepage();
			exit(0);
		}
	}
}

&Header::errorbox($errormessage);
&Header::infobox($message);

# Show the confirmation page for a disk initialization request.
if ($show_confirm && defined($confirm_disk)) {
	&print_confirm_box($confirm_disk, $confirm_filesystem);
	&Header::closepage();
	exit(0);
}

############################################################################################################################
############################################################################################################################

&Header::openbox('100%', 'center', _('Detected Drives'));

	# Re-read the volumes if an action has been performed.
	if ($extrahdsettings{'ACTION'}) {
		%volumes = &Filesystem::volumes_status(
			"devices" => "all",
			"uuids" => "True"
		);
		%labels = &General::block_device_labels();
	}

	# Re-read the device config file.
	&load_configured_drives();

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

&print_initialize_box();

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

#
## (Re-)loads the list of configured drives from the device file.
#
sub load_configured_drives {
	%configured_drives = ();

	-e $devicefile or die "Unable to read $devicefile";

	foreach my $line (&General::read_file($devicefile, { keep_newlines => 1 })) {
		my ($uuid, $fs, $path) = split(/\;/, $line);
		$configured_drives{$uuid} = $path if (defined($uuid));
	}
}

#
## Reads a property of a block device from udev.
#
sub udev_property {
	my ($device, $property) = @_;

	my @output = &General::system_output(
		{ stderr => 0 },
		"/bin/udevadm", "info", "--query=property", "--name=$device"
	);

	foreach my $line (@output) {
		chomp($line);
		if ($line =~ /^\Q${property}\E=(.*)\z/) {
			return $1;
		}
	}

	return undef;
}

my %disk_serial_cache;

#
## Returns the udev serial of a disk (used as a stable identifier).
#
sub disk_serial {
	my ($device) = @_;

	unless (exists($disk_serial_cache{$device})) {
		my $serial = &udev_property($device, "ID_SERIAL");
		$disk_serial_cache{$device} = defined($serial) ? $serial : "";
	}

	return $disk_serial_cache{$device};
}

#
## Returns true for the kernel names of whole physical disks.
#
sub is_supported_disk_name {
	my ($name) = @_;

	return ($name =~ m/^(?:sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)\z/);
}

#
## Returns true if the disk contains the root or boot file system.
#
sub disk_is_system {
	my ($device) = @_;

	my @partitions = @{ $volumes{$device}{'partitions'} // [] };

	foreach my $node ($device, @partitions) {
		my $mpoint = $volumes{$node}{'mpoint'} // "";
		return 1 if ($mpoint eq "/" || $mpoint =~ m{^/boot});
	}

	return 0;
}

#
## Returns true if the disk or one of its partitions is mounted, used as swap,
## part of a RAID/LVM group or configured in ExtraHD.
#
sub disk_has_active_use {
	my ($device) = @_;

	my @partitions = @{ $volumes{$device}{'partitions'} // [] };

	foreach my $node ($device, @partitions) {
		my $info = $volumes{$node} // {};
		my $mpoint = $info->{'mpoint'} // "";

		return 1 if ($mpoint ne "");
		return 1 if (($info->{'filesystem'} // "") eq "swap");
		return 1 if ($info->{'lvm_group'});
		return 1 if (&is_grouped_member($node));

		my $uuid = $info->{'uuid'};
		return 1 if (defined($uuid) && exists($configured_drives{"UUID=" . $uuid}));
	}

	return 0;
}

#
## Returns true if the disk already contains partitions or a file system.
#
sub disk_is_dirty {
	my ($device) = @_;

	my @partitions = @{ $volumes{$device}{'partitions'} // [] };

	return 1 if (@partitions);

	foreach my $node ($device, @partitions) {
		return 1 if (($volumes{$node}{'uuid'} // "") ne "");
		return 1 if (($volumes{$node}{'filesystem'} // "") ne "");
	}

	return 0;
}

#
## Collects the information about a disk that is shown in the web interface.
#
sub disk_info {
	my ($device) = @_;

	my $vendor = $volumes{$device}{'vendor'} // "";
	my $model = $volumes{$device}{'model'} // "";
	my $name = join(" ", grep { $_ ne "" } ($vendor, $model));
	$name = _('Unknown') if ($name eq "");

	my $size = &General::format_bytes($volumes{$device}{'size'} // 0);
	my @partitions = @{ $volumes{$device}{'partitions'} // [] };

	return {
		device     => $device,
		serial     => &disk_serial($device),
		model      => $name,
		size       => $size,
		partitions => \@partitions,
		dirty      => &disk_is_dirty($device),
		system     => &disk_is_system($device),
		active     => &disk_has_active_use($device),
	};
}

#
## Resolves a disk serial to the unique matching block device.
#
sub find_disk_by_serial {
	my ($serial) = @_;

	return undef unless (defined($serial) && $serial ne "");

	my $found;
	my $count = 0;

	foreach my $block_device (&Filesystem::get_block_devices()) {
		next unless (&is_supported_disk_name($block_device));

		my $device = "/dev/$block_device";
		next unless (&disk_serial($device) eq $serial);

		$found = $device;
		$count++;
	}

	return ($count == 1) ? $found : undef;
}

#
## Returns true if the given file system can be used to initialize a disk.
#
sub is_supported_filesystem {
	my ($filesystem) = @_;

	return 0 unless (defined($filesystem));

	return scalar(grep { $_ eq $filesystem } @supported_filesystems) ? 1 : 0;
}

#
## Shows the form to initialize an empty disk.
#
sub print_initialize_box {
	my @candidates = ();

	foreach my $block_device (&Filesystem::get_block_devices()) {
		next unless (&is_supported_disk_name($block_device));

		my $device = "/dev/$block_device";

		next if (&disk_is_system($device));
		next if (&disk_has_active_use($device));
		next if (&disk_serial($device) eq "");

		push(@candidates, &disk_info($device));
	}

	return unless (@candidates);

	&Header::openbox('100%', 'center', _('Initialize Disk'));

	print "<p>" . &Header::escape(_('This function creates a new GPT partition table with a single partition on a disk and formats it with ext4 or btrfs. All data on the selected disk will be permanently erased.')) . "</p>\n";
	print "<p class='has-text-danger'>" . &Header::escape(_('Select a disk to initialize. You will be asked to confirm the operation before anything is changed.')) . "</p>\n";

	my $table = UI::Table->new(
		columns => [
			{ title => _('Device') },
			{ title => _('Model') },
			{ title => _('Serial') },
			{ title => _('Size'), align => "right" },
			{ title => _('Status') },
		],
	);

	foreach my $info (@candidates) {
		my $status = $info->{'dirty'}
			? _('Contains existing data or partitions')
			: _('Empty');

		my $form = "<form method='post' action='" . &Header::escape($ENV{'SCRIPT_NAME'}) . "'>"
			. &Header::csrf_field()
			. "<input type='hidden' name='ACTION' value='" . &Header::escape(_('Initialize')) . "' />"
			. "<input type='hidden' name='DISK_SERIAL' value='" . &Header::escape($info->{'serial'}) . "' />"
			. UI::Form->button(_('Initialize'), name => undef, style => "danger")
			. "</form>";

		$table->add_row([
			$info->{'device'},
			$info->{'model'},
			$info->{'serial'},
			$info->{'size'},
			$status,
		], actions => [ { html => $form } ]);
	}

	print $table->render();

	&Header::closebox();
}

#
## Shows the confirmation page before a disk is initialized.
#
sub print_confirm_box {
	my ($info, $filesystem) = @_;

	# Fall back to the default if no valid file system was submitted
	$filesystem = $supported_filesystems[0] unless (&is_supported_filesystem($filesystem));

	&Header::openbox('100%', 'center', _('Confirm Disk Initialization'));

	print "<p class='has-text-danger'><strong>" . &Header::escape(_('All data on this disk will be permanently erased!')) . "</strong></p>\n";
	print "<p>" . &Header::escape(sprintf(_('A new GPT partition table with a single %s partition will be created.'), $filesystem)) . "</p>\n";

	print &Header::facts(
		[ _('Device'),      &Header::escape($info->{'device'}) ],
		[ _('Model'),       &Header::escape($info->{'model'}) ],
		[ _('Serial'),      &Header::escape($info->{'serial'}) ],
		[ _('Size'),        &Header::escape($info->{'size'}) ],
		[ _('File system'), &Header::escape($filesystem) ],
		[ _('Status'),      &Header::escape($info->{'dirty'} ? _('Contains existing data or partitions') : _('Empty')) ],
	);

	if ($info->{'dirty'}) {
		print "<p class='has-text-danger'>" . &Header::escape(_('This disk is not empty. All existing partitions and data on it will be destroyed.')) . "</p>\n";

		if (@{ $info->{'partitions'} }) {
			print "<p>" . &Header::escape(_('Existing partitions:')) . "</p>\n";
			print "<ul>\n";

			foreach my $partition (@{ $info->{'partitions'} }) {
				my $fs = $volumes{$partition}{'filesystem'} // "";
				my $size = &General::format_bytes($volumes{$partition}{'size'} // 0);

				my $line = $partition . " (" . $size;
				$line .= ", " . $fs if ($fs ne "");
				$line .= ")";

				print "\t<li>" . &Header::escape($line) . "</li>\n";
			}

			print "</ul>\n";
		}
	}

	print "<hr />\n";

	my $form = UI::Form->new(
		values => \%extrahdsettings,
		hidden => {
			ACTION      => _('Initialize'),
			DISK_SERIAL => $info->{'serial'},
		},
		action => $ENV{'SCRIPT_NAME'},
	);

	$form->radio("DISK_FS", _('File system'),
		options => [
			[ "ext4",  _('ext4 (default)') ],
			[ "btrfs", _('btrfs') ],
		],
		inline => 1,
		help => _('ext4 is simple and widely supported. btrfs adds checksums and is often used for network storage.'),
	);

	$form->text("CONFIRM", _('Confirmation'),
		required => 1,
		placeholder => "ERASE",
		help => sprintf(_('Type %s to confirm that the disk will be erased.'), "ERASE"),
	);

	$form->submit(_('Erase and Initialize'), name => undef, style => "danger");
	$form->submit(_('Back'), name => undef, form => "extrahd-back");

	print $form->render();
	print "<form method='get' action='" . &Header::escape($ENV{'SCRIPT_NAME'}) . "' id='extrahd-back'></form>\n";

	&Header::closebox();
}

#
## Returns the translated text for a stage reported by the helper.
#
sub initialization_stage_text {
	my ($stage, $filesystem) = @_;

	$filesystem = $supported_filesystems[0] unless (&is_supported_filesystem($filesystem));

	my %stages = (
		checking     => _('Checking the disk...'),
		wiping       => _('Removing old signatures...'),
		partitioning => _('Creating a new partition table...'),
		waiting      => _('Waiting for the new partition to appear...'),
		formatting   => sprintf(_('Creating the %s filesystem...'), $filesystem),
		uuid         => _('Reading the new filesystem UUID...'),
	);

	return $stages{$stage};
}

#
## Escapes a string so that it can be used as a JavaScript string literal.
#
sub js_string {
	my ($value) = @_;

	$value = "" unless (defined($value));
	$value =~ s/\\/\\\\/g;
	$value =~ s/"/\\"/g;
	$value =~ s/\r/\\r/g;
	$value =~ s/\n/\\n/g;
	$value =~ s/</\\u003c/g;
	$value =~ s/>/\\u003e/g;
	$value =~ s/&/\\u0026/g;

	return "\"" . $value . "\"";
}

#
## Updates the progress bar on the disk initialization page.
#
sub print_init_progress {
	my ($value, $text) = @_;

	printf("<script type=\"text/javascript\">extrahdInitProgress(%d, %s);</script>\n",
		int($value), &js_string($text));
}

#
## Initializes a disk through the privileged helper and displays the progress
## while the operation is running.
#
sub run_disk_initialization {
	my ($info, $serial, $filesystem) = @_;

	$filesystem = $supported_filesystems[0] unless (&is_supported_filesystem($filesystem));

	&Header::openbox('100%', 'center', _('Initializing Disk'));

	print "<p class='has-text-danger'><strong>" . &Header::escape(_('Do not disconnect the disk or power off the device while it is being initialized.')) . "</strong></p>\n";

	print &Header::facts(
		[ _('Device'),      &Header::escape($info->{'device'}) ],
		[ _('Model'),       &Header::escape($info->{'model'}) ],
		[ _('Serial'),      &Header::escape($info->{'serial'}) ],
		[ _('Size'),        &Header::escape($info->{'size'}) ],
		[ _('File system'), &Header::escape($filesystem) ],
	);

	print <<'END';
<progress id="extrahd-init-bar" class="progress" value="0" max="100" style="width: 100%; height: 1em;">0%</progress>
<p id="extrahd-init-text"></p>
<script type="text/javascript">
function extrahdInitProgress(value, text) {
	var bar = document.getElementById("extrahd-init-bar");
	var label = document.getElementById("extrahd-init-text");
	if (bar) {
		bar.value = value;
		bar.setAttribute("title", value + "%");
	}
	if (label) {
		label.textContent = text;
	}
}
</script>
END

	&print_init_progress(0, _('Preparing...'));

	print "<p class='help'>" . &Header::escape(_('Formatting a large disk can take several minutes. Please keep this page open until the operation has finished.')) . "</p>\n";

	my $pid = open(my $fh, "-|");
	if (!defined($pid)) {
		print "<p class='has-text-danger'><strong>" . &Header::escape(sprintf(_('Could not start the disk initialization: %s'), $!)) . "</strong></p>\n";
		&Header::closebox();
		return;
	}

	if ($pid == 0) {
		# Send the error output of the helper through the same pipe
		open(STDERR, ">&STDOUT");
		exec("/usr/local/bin/extrahdctrl", "prepare-disk", $serial, $filesystem, "erase");
		exit(127);
	}

	my ($partition, $uuid) = ("", "");
	my @errors;

	while (my $line = <$fh>) {
		chomp($line);

		if ($line =~ /^PROGRESS=(\d{1,3}) ([a-z]+)\z/) {
			my ($value, $stage) = ($1, $2);
			next if ($value > 100);

			my $text = &initialization_stage_text($stage, $filesystem);
			&print_init_progress($value, $text) if (defined($text));
		} elsif ($line =~ /^PARTITION=(.+)\z/) {
			$partition = $1;
		} elsif ($line =~ /^UUID=(.+)\z/) {
			$uuid = $1;
		} elsif ($line =~ /\S/) {
			push(@errors, $line);
		}
	}

	close($fh);
	my $raw_status = $?;

	if ($raw_status == 0) {
		&print_init_progress(100, _('Finished'));

		if ($partition ne "" && $uuid ne "") {
			print "<p class='has-text-success'><strong>" . sprintf(_('The disk %s has been initialized and formatted with %s. The new partition %s has UUID %s and can now be mounted.'),
				&Header::escape($info->{'device'}), &Header::escape($filesystem), &Header::escape($partition), &Header::escape($uuid)) . "</strong></p>\n";
		} else {
			print "<p class='has-text-success'><strong>" . sprintf(_('The disk %s has been initialized and formatted with %s.'),
				&Header::escape($info->{'device'}), &Header::escape($filesystem)) . "</strong></p>\n";
		}
	} else {
		my $result = join(" ", @errors);
		$result =~ s/\s+/ /g;
		$result =~ s/^\s+|\s+$//g;
		$result = _('Unknown error') if ($result eq "");

		print "<p class='has-text-danger'><strong>" . sprintf(_('Could not initialize the disk: %s'),
			&Header::escape($result)) . "</strong></p>\n";
		print "<p>" . &Header::escape(_('The disk may have been partially modified.')) . "</p>\n";
	}

	print "<p><a href='" . &Header::escape($ENV{'SCRIPT_NAME'}) . "'>" . &Header::escape(_('Back')) . "</a></p>\n";

	&Header::closebox();
}
