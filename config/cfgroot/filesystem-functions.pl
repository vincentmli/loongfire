#!/usr/bin/perl -w
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2024  IPFire Team  <info@ipfire.org>                     #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 2 of the License, or           #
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

package Filesystem;

require '/var/ipfire/general-functions.pl';

use strict;

# Import perl module to get details about the space usage.
use Filesys::Df;

# Import perl module to conntect to DBus.
use Net::DBus;

# Variable which holds the current handle to the snapperd DBus connection.
my $snapperd;

# Variable which holds the error message if the last call of snapperd has failed.
my $snapperd_error;

# SYSFS directory which contains all block device data.
my $sysfs_block_dir = "/sys/class/block";

# Directory where the uuid mappings can be found.
my $uuid_dir = "/dev/disk/by-uuid";

# Snapperd default config for rootfs.
our $snapperd_config = "root";

#
## Function to connect to the system bus (DBus) and return
## a handle to the snapperd service.
##
## Returns nothing if snapperd could not be reached.
#
sub connect_dbus_snapperd () {
	# Return the handle if we already have a connection to snapperd via DBus.
	return $snapperd if ($snapperd);

	# Net::DBus throws an exception if the system bus or snapperd
	# is not available which must not terminate the caller.
	eval {
		# Connect to the system bus
		my $bus = Net::DBus->system;

		# Search for the snapper object
		my $handle = $bus->get_service("org.opensuse.Snapper");

		# Connect to the snapper instance.
		$snapperd = $handle->get_object("/org/opensuse/Snapper");
	};

	# Return the handle or nothing on failure.
	return $snapperd;
}

#
## Function to call a method of snapperd over DBus.
##
## Requires the name of the method, followed by its arguments.
##
## Returns what the method has returned, or nothing if snapperd could
## not be reached or the call has failed. In that case, the reason can
## be obtained by calling snapperd_error().
#
sub snapperd_call ($@) {
	my ($method, @arguments) = @_;

	# Reset the error of the previous call.
	undef $snapperd_error;

	# Connect to snapper daemon via DBus.
	my $handle = &connect_dbus_snapperd();

	# Abort if snapperd could not be reached.
	unless ($handle) {
		$snapperd_error = "Could not connect to snapperd";
		return;
	}

	# Call the method and catch the exception if it fails.
	my @return = eval { $handle->$method(@arguments) };

	if ($@) {
		# Store the reason.
		$snapperd_error = "$@";
		chomp($snapperd_error);

		return;
	}

	# Return everything, or the first value when called in scalar context.
	return wantarray ? @return : $return[0];
}

#
## Function which returns the error message if the last call of
## snapperd has failed, or nothing if it has been successful.
#
sub snapperd_error () {
	return $snapperd_error;
}

#
## Function which returns a lot of details about the known devices
## as a hash of hashes.
##
## Please note that all size values are in bytes!
##
## Passing the following options as a hash allows to customize what
## should be returned:
##
## * devices => "all" - To get details about all known devices
## * uuids => "True" - To also grab the UUIDS for each device
## * df => "True" - To grab details about the filesystem usage
##
## Example: {'/dev/vda1' => {
#			'free' => '1234567890',
#			'size' => '1234567890',
#			'filesystem' => 'ext4',
#			'avail' => '1234567890',
#			'percent_free' => 60,
#			'percent_used' => 40,
#			'mount_options' => 'rw,noatime,....',
#			'used' => '1234567890',
#			'mpoint' => '/somewhere'
#			}
#	};
#
sub volumes_status (%) {
	my (%options) = @_;
	my %volumes;

	# Defaults.
	my %defaults = (
		"devices" => "mounted",
		"uuids" => "False",
		"df" => "False"
	);

	# Merge and overwrite the defaults with the given options.
	%options = (%defaults, %options);

	# Grab all available devices if requested.
	if($options{'devices'} eq "all") {
		# Get all available devices.
		my @devices = &get_block_devices();

		# Loop through the array of devices.
		foreach my $device (@devices) {
			my $dev_name = "/dev/" . "$device";

			# Get the device vendor.
			my $vendor = &get_device_vendor($device);

			# Add the grabbed vendor to the hash of volumes.
			$volumes{$dev_name}{'vendor'} = $vendor if($vendor);

			# Get the device model.
			my $model = &get_device_model($device);

			# Add the grabbed model to the hash of volumes.
			$volumes{$dev_name}{'model'} = $model if($model);

			# Grab the size of the device.
			my $size = &get_device_size($device);

			# Add the size to the hash of volumes.
			$volumes{$dev_name}{'size'} = $size if($size);

			# Try to obtain the device mapper (LVM) group name.
			my $lvm_group = &get_device_mapper_group($device);

			# Add the grabbed lvm group name to the hash of volumes.
			$volumes{$dev_name}{'lvm_group'} = $lvm_group if($lvm_group);

			# Try to grab the members in case it is a grouped device (mdraid).
			my @mdraid_members = &get_mdraid_members($device);

			# Add the mdraid members to the hash of volumes.
			$volumes{$dev_name}{'mdraid_members'} = [ @mdraid_members ] if(@mdraid_members);

			# Grab the device partitions.
			my @partitions = &get_device_partitions($device);
			my @partlist = ();

			# Loop through the array of partitions.
			foreach my $partition(@partitions) {
				my $dev_name = "/dev/" . "$partition";

				# Add the partition to the partlist array.
				push(@partlist, $dev_name);

				# Grab the size of the partition.
				my $size = &get_device_size($partition);

				# Add the size to the hash of volumes.
				$volumes{$dev_name}{'size'} = $size if ($size);
			}

			# Add the array of partitions to the hash of volumes.
			$volumes{$dev_name}{'partitions'} = [ @partlist ] if (@partlist);
		}
	}

	# Obtain the uuids if requested.
	if ($options{'uuids'} eq "True") {
		# Open uuid directory and read-in the current known uuids.
		opendir(UUIDS, "$uuid_dir");

		# Loop through the uuids.
		foreach my $uuid (readdir(UUIDS)) {
			# Skip . and ..
			next if($uuid eq "." or $uuid eq "..");

			# Skip everything which is not a symbolic link.
			next unless(-l "$uuid_dir/$uuid");

			# Resolve the target of the symbolic link.
			my $target = readlink("$uuid_dir/$uuid");

			# Split the link target into pieces.
			my @tmp = split("/", $target);

			# Assign the last element of the array to the dev variable.
			my $device = "/dev/" . "$tmp[-1]";

			# Add the found uuid to the volumes hash.
			$volumes{$device}{'uuid'} = $uuid unless($volumes{$device}{'uuid'});
		}

		# Close directory handle.
		closedir(UUIDS);
	}

	# Open and read-in the current mounts from the
	# kernel file system.
	open(MOUNT, "/proc/mounts");

	# Loop through the known mounts.
	while(<MOUNT>) {
		# Skip mounts which does not belong to a device.
		next unless ($_ =~ "^/dev");

		# Cut the line into pieces and assign nice variables.
		my ($dev, $mpoint, $fs, $options, $a, $b) = split(/ /, $_);

		# Check if the processed device is not part of the hash and
		# add the grabbed data.
		$volumes{$dev}{'filesystem'} = $fs unless($volumes{$dev}{'filesystem'});
		$volumes{$dev}{'mount_options'} = $options unless($volumes{$dev}{'mount_options'});
		$volumes{$dev}{'mpoint'} = $mpoint unless($volumes{$dev}{'mpoint'});

		if ($options{'df'} eq "True") {
			# Ask the kernel for the space usage and request the output
			# in bytes (1).
			#
			# This is being used for BTRFS as well: The kernel knows best
			# how much can still be written as it takes the RAID profile
			# into account, and it reports no space left at all once the
			# filesystem is running out of space for metadata - which is
			# when writes begin to fail, no matter how much space is left
			# for data. The number of allocated chunks is no measure for
			# this, as space is being allocated in large chunks well ahead
			# of being used.
			my $df = Filesys::Df::df($mpoint, 1);

			# Assign grabbed storrage details to the hash.
			if (defined($df)) {
				$volumes{$dev}{"size"} = $df->{blocks};
				$volumes{$dev}{"free"} = $df->{bfree};
				$volumes{$dev}{"avail"} = $df->{bavail};
				$volumes{$dev}{"used"} = $df->{used};
				$volumes{$dev}{"percent_used"} = $df->{per};
				$volumes{$dev}{"percent_free"} = int(100) - $df->{per};

				# Undefine created df object for the processed mountpoint.
				undef $df;
			}
                }
        }

        # Close file handle.
        close(MOUNT);

	# Open and read the swaps file.
	open(SWAP, "/proc/swaps");

	# Loop though the file content.
	while(<SWAP>) {
		# Skip lines which does not belong to a device.
		next unless ($_ =~ "^/dev");

		# Split the line and assign nice variables.
		my ($dev, $type, $size, $used, $prio) = split(/ /, $_);

		# Assign "swap" as filesystem if the volume is used as swap.
		$volumes{$dev}{"filesystem"} = "swap" unless($volumes{$dev}{"filesystem"});
	}

	# Close file handle.
	close(SWAP);

	# Return the hash of hashes.
	return %volumes;
}

#
## Returns the vendor of a given block device.
#
sub get_device_vendor ($) {
	my ($device) = @_;

	# Assign device directory.
	my $device_dir = "$sysfs_block_dir/$device";

	# Abort and return nothing if the device dir does not exist
	# or no vendor file exists.
	return unless(-d "$device_dir");
	return unless(-f "$device_dir/device/vendor");

	# Open and read-in the device vendor.
	open(VENDOR, "$device_dir/device/vendor");
	my $vendor = <VENDOR>;
	close(VENDOR);

	# Abort and return nothing if no vendor could be read.
	return unless($vendor);

	# Remove any newlines from the vendor string.
	chomp($vendor);

	# Return the omited vendor.
	return $vendor;
}

#
## Returns the model name (string) of a given block device.
#
sub get_device_model ($) {
	my ($device) = @_;

	# Assign device directory.
	my $device_dir = "$sysfs_block_dir/$device";

	# Abort and return nothing if the device dir does not exist
	# or no model file exists.
	return unless(-d "$device_dir");
	return unless(-f "$device_dir/device/model");

	# Open and read-in the device model.
	open(MODEL, "$device_dir/device/model");
	my $model = <MODEL>;
	close(MODEL);

	# Abort and return nothing if no model could be read.
	return unless($model);

	# Remove any newlines from the model string.
	chomp($model);

	# Return the model string.
	return $model;
}

#
## Returns the size of a given device in bytes.
#
sub get_device_size ($) {
	my ($device) = @_;

	# Assign device directory.
	my $device_dir = "$sysfs_block_dir/$device";

	# Abort and return nothing if the device dir does not exist
	# or no size file exists.
	return unless(-d "$device_dir");
	return unless(-f "$device_dir/size");

	# Open and read-in the device size.
	open(SIZE, "$device_dir/size");
	my $size = <SIZE>;
	close(SIZE);

	# Abort and return nothing if the size could not be read.
	return unless($size);

	# Remove any newlines for the size string.
	chomp($size);

	# The omited size only contains the amount of blocks from the
	# given device. To convert this into bytes we have to multiply this
	# value with 512 bytes for each block. This is a static value used by
	# the linux kernel.
	$size = $size * 512;

	# Return the size in bytes.
	return $size;
}

#
## Function which return an array with all available block devices.
#
sub get_block_devices () {
	my @devices;

	# Open directory from kernel sysfs.
	opendir(DEVICES, "/sys/block");

	# Loop through the directory.
	while(readdir(DEVICES)) {
		# Skip . and ..
		next if($_ =~ /^\.$/);
		next if($_ =~ /^\..$/);

		# Skip any loopback and ram devices.
		next if($_ =~ "^loop");
		next if($_ =~ "^ram");

		# Add the device to the array of found devices.
		push(@devices, $_);
	}

	# Close directory handle.
	closedir(DEVICES);

	# Sort the block devices alphabetically.
	@devices = sort(@devices);

	# Return the devices array.
	return @devices;
}

#
## Function which return all partitions of a given block device.
#
sub get_device_partitions ($) {
	my ($device) = @_;

	# Array to store the known partitions for the given
	# device.
	my @partitions;

	# Assign device directory.
	my $device_dir = "$sysfs_block_dir/$device";

	# Abort and return nothing if the device dir does not exist.
	return unless(-d "$device_dir");

	# Open device directory.
	opendir(DEVICE, "$sysfs_block_dir/$device");

	# Loop through the directory
	while(readdir(DEVICE)) {
		# Skip everything which does not start with the device name.
		next unless($_ =~ "^$device");

		# Add found partition to the array of partitions.
		push(@partitions, $_);
	}

	# Close directory handle.
	closedir(DEVICE);

	# Sort the array of partitions.
	@partitions = sort(@partitions);

	# Return the sortet array.
	return @partitions;
}

#
## Function which will collect the members of a grouped device (mdraid) and returns them as array.
#
sub get_mdraid_members ($) {
	my ($device) = @_;

	# Generate device directory.
	my $device_dir = "$sysfs_block_dir/$device";

	# Skip device if it has no members.
	# In this case the "slaves" directory does not exist.
	return unless (-e "$device_dir/slaves");

	# Tempoarary array to store the members of a group.
	my @members = ();

	# Grab all members.
	opendir(MEMBERS, "$device_dir/slaves");
	while(readdir(MEMBERS)) {
		next if($_ eq ".");
		next if($_ eq "..");

		# Format found member with full /dev path.
		my $member = "/dev/" . "$_";

		# Add the found member to the array of members.
		push(@members, $member);
	}

	closedir(MEMBERS);

	# Skip the device if no members could be grabbed.
	return unless (@members);

	# Sort the members in alpabetical order.
	@members = sort(@members);

	# Return the sorted array.
	return @members;
}

#
## Function which tries to obtain the group name in case it is managed by the device mapper (LVM).
#
sub get_device_mapper_group ($) {
	my ($device) = @_;

	# Generate  device directory.
	my $device_dir = "$sysfs_block_dir/$device";

	# Skip the device if it is not managed by device mapper
	# In this case the "bd" is not present.
	return unless (-e "$device_dir/dm");

	# Grab the group and volume name.
	open(NAME, "$device_dir/dm/name") if (-e "$device_dir/dm/name");
	my $name = <NAME>;
	close(NAME);

	# Skip device if no name could be determined.
	return unless($name);

	# Remove any newlines from the name string.
	chomp($name);

	# Generate path to the dev node in devfs.
	my $dev_path = "/dev/mapper/$name";

	# Return the path.
	return $dev_path;
}

#
## Function which returns true if the given mountpoint contains a BTRFS.
#
sub is_btrfs($) {
	my ($mpoint) = @_;

	# Call the volumes status function without any additional arguments
	# so we only get the mounted volumes, without df details or uuids.
	my %volumes = &volumes_status();

	# Loop through the hash of volumes.
	foreach my $volume (sort keys %volumes) {
		# Skip volumes which do not have a mount point.
		next unless ($volumes{$volume}{'mpoint'});

		# Skip volume if it is not mounted to the requested mpoint.
		next unless ($volumes{$volume}{'mpoint'} eq "$mpoint");

		# Return "1" (True) if the requested mountpoint is mounted as BTRFS.
		return 1 if ($volumes{$volume}{'filesystem'} eq "btrfs");
	}

	# Return nothing if the mointpoint is not mounted as BTRFS.
	return;
}

#
## Function which returns true if snapshots of the root filesystem are supported.
##
## That is the case if it is a BTRFS with the subvolume for the snapshots and without
## the separate subvolumes of the old layout, which snapshots do not contain and which
## would therefore be inconsistent with them when they are being restored.
#
sub has_snapshots () {
	# The mount points of the subvolumes of the old layout
	my %old_layout = map { $_ => 1 } (
		"/root", "/var/cache", "/var/ipfire/backup", "/var/lib", "/var/log", "/var/mail", "/var/tmp",
	);

	my ($root, $snapshots);

	open(my $fh, "<", "/proc/mounts") or return;

	while (my $line = <$fh>) {
		my ($device, $mpoint, $fstype) = split(/\s+/, $line);

		next unless ($fstype eq "btrfs");

		# The old layout does not support snapshots
		return if ($old_layout{$mpoint});

		$root = 1 if ($mpoint eq "/");
		$snapshots = 1 if ($mpoint eq "/.snapshots");
	}

	close($fh);

	return ($root && $snapshots) ? 1 : undef;
}

#
## Function to create BTRFS snapshots by calling snapperd over DBus.
#
## The arguments must be an ID, additional can be a comment and a type
## (single, default, current, pre, post, restore) - defaults to "default" if no type
## is given. "current" is a snapshot of the system that is running right now, which
## is what "snapper rollback" creates as a backup before it switches to another one.
##
## Returns the ID of the newly created snapshot.
#
sub btrfs_create_snapshot ($$$) {
	my ($comment, $type, $id) = @_;

	# Array which contains the arguments, passed over DBus.
	my @arguments = ("$snapperd_config");

	# Default value for comment, if nothing has been given.
	$comment //= "";

	# Set the snapshot type to default, if nothing has been given.
	$type //= "default";

	# The snapshots of Core Updates are cleaned up automatically by the cron job. All
	# others stay until somebody removes them, in particular the initial snapshot.
	my $cleanup = (($type eq "pre") || ($type eq "post") || ($type eq "current")) ? "number" : "";

	# Empty hash for possible userdata.
	# Needs to be passed to the snapshot methods.
	my %userdata = ();

	# The backups of the running system are important, so that snapper keeps them longer.
	$userdata{"important"} = "yes" if ($type eq "current");

	# Variable which contains the ID of the new created snapshot.
	my $snapshot;

	# Hash to map the given type to the corresponding DBus call.
	my %snapperd_snapshot_methods = (
		"single" => "CreateSingleSnapshotV2",
		"default" => "CreateSingleSnapshotOfDefault",
		"current" => "CreateSingleSnapshot",
		"pre" => "CreatePreSnapshot",
		"post" => "CreatePostSnapshot",
		"restore" => "CreateSingleSnapshotV2",
	);

	# Early exit if an unknown type has been requested.
	return unless ($snapperd_snapshot_methods{$type});

	# Single, post and restore requires an ID to be passed.
	if (($type eq "single") || ($type eq "post") || ($type eq "restore")) {
		# Abort if no ID has been given.
		return unless($id);

		# Add the ID to the array of arguments.
		push(@arguments, $id);
	}

	# Single and default snapshots could be writeable, but should be created as read-only.
	push(@arguments, "True") if (($type eq "single") || ($type eq "default"));

	# Snapshots of type restore must be write-able.
	# To archive this, the next argument must be empty.
	push(@arguments, "") if ($type eq "restore");

	# Add the comment to the array of arguments.
	push(@arguments, $comment);

	# Add the cleanup value.
	push(@arguments, $cleanup);

	# Grab the snapper method from hash.
	my $snapperd_method = $snapperd_snapshot_methods{$type};

	# Send the snapshot command with the arguments over DBus to the snapper daemon.
	$snapshot = &snapperd_call($snapperd_method, @arguments, \%userdata);

	# Return the snapshot ID or nothing if the snapshot could not be created.
	return $snapshot;
}

#
## Function to delete existing snapshots by calling snapperd over DBus.
##
## Requires an array with one or more snapshot ID's to delete.
##
## Returns nothing on success, or an error message on failure.
#
sub btrfs_delete_snapshot (@) {
	my (@ids) = @_;

	# Exit if not any ID has been given.
	return unless (@ids);

	# Call the snapperd delete method over DBus to delete the given ID's.
	&snapperd_call("DeleteSnapshots", $snapperd_config, \@ids);

	# Return the error message or nothing on success.
	return &snapperd_error();
}

#
## Function to get all known snapshots.
##
## Returns a reference to an array which holds one array for each snapshot,
## or nothing on failure.
#
sub btrfs_list_snapshots () {
	# Call the snapperd method to get the list of snapshots.
	my $snapshots = &snapperd_call("ListSnapshots", $snapperd_config);

	# Return the list or nothing on failure.
	return $snapshots;
}

#
## Function to get the current set default subvolume.
##
## Returns the ID.
#
sub btrfs_get_default_subvolume () {
	my $id;

	# Call snapperd method to obtain the current set default subvolume.
	# Returns a tuple with ["1 (True)", "ID"] on success.
	my @return = &snapperd_call("GetDefaultSnapshot", $snapperd_config);

	# Exit if no valid return.
	return unless(@return);

	# Grab the subvolume id from the returned array.
	$id = $return[1];

	# Return the ID or nothing on failure.
	return $id;
}

#
## Function to get the current active subvolume.
##
## Returns the ID.
#
sub btrfs_get_active_subvolume () {
	my $id;

	# Call snapperd method to obtain the current active subvolume.
	# Returns also a tuple with ["1 (True), "ID"] on success.
	my @return = &snapperd_call("GetActiveSnapshot", $snapperd_config);

	# Exit on empty return.
	return unless(@return);

	# Grab the active subvolume id from the returned array.
	$id = $return[1];

	# Return the ID or nothing on failure.
	return $id;
}

#
## Function to set a new default subvolume.
##
## Requires a given ID.
##
## Returns nothing on success, or an error message on failure.
#
sub btrfs_set_default_subvolume ($) {
	my ($id) = @_;

	# Early exit if no ID is given.
	return unless ($id);

	# Call snapperd method to set the new default subvolume.
	&snapperd_call("SetDefaultSnapshot", $snapperd_config, $id);

	# Return the error message or nothing on success.
	return &snapperd_error();
}

#
## Function to check if a subvolume is read-only.
##
## Requires a given ID.
#
sub btrfs_is_subvolume_read_only ($) {
	my ($id) = @_;

	# Early exit if no ID is given.
	return undef unless ($id);

	# Call snapperd DBus method.
	if (&snapperd_call("IsSnapshotReadOnly", $snapperd_config, $id)) {
		# Snapshot is read-only - return 1;
		return 1;
	}

	# Snapshot is write-able, or its state could not
	# be determined - return nothing;
	return;
}

1;

# Remove or uncomment the next line to run the testsuite.
__END__

sub testsuite() {
	# Test the volume status function.
	my %test = &volumes_status(
		"devices" => "all",
		"uuids" => "True",
		"df" => "True"
	);

	# Check the hash contains anything.
	if (%test) {
		print "volumes_status() - PASSED!\n";
	}

	# Drop the test hash
	undef(%test);

	# BTRFS RELATED TESTS!
	if (&is_btrfs("/")) {
		print "&is_btrfs() - Performing BTRFS tests!\n";

		&btrfs_tests();
	} else {
		print "&is_btrfs() - Skipped BTRFS tests!\n";
	}
}

sub btrfs_tests() {
	# Comment for test snapshots.
	my $test_comment = "xxxTESTSNAPSHOTxxx";

	# Array to delete the test snapshots afterwards.
	my @delete_snapshots;

	# Try to connect to snapper daemon via DBus.
	$snapperd = &connect_dbus_snapperd () unless ($snapperd);

	# Check if the snapperd variable contains a handle.
	if ($snapperd) {
		print "connect_snapperd_dbus() - PASSED!\n";
	} else {
		print "connect_snapperd_dbus() - FAILED!\n";
		exit(1);
	}

	# Create a single testsnapshot.
	my $default_id = &btrfs_create_snapshot($test_comment);
	my $single_id = &btrfs_create_snapshot($test_comment, "single", $default_id);
	my $pre_id = &btrfs_create_snapshot($test_comment, "pre");
	my $post_id = &btrfs_create_snapshot($test_comment, "post", $pre_id);
	my $restore_id = &btrfs_create_snapshot($test_comment, "restore", $default_id);

	# Check if the snapshots could be created.
	if ((! $default_id) || (! $single_id) || (! $pre_id) || (! $post_id) || (! $restore_id)) {
		print "btrfs_create_snapshot() - FAILED!\n";
	} else {
		print "btrfs_create_snapshot() - PASSED!\n";
		print "\t Default: $default_id\n";
		print "\t Single: $single_id\n";
		print "\t Pre: $pre_id\n";
		print "\t Post: $post_id\n";
		print "\t Restore: $restore_id\n";
	}

	# Default snapshots are allways read-only - so check if it is.
	if (&btrfs_is_subvolume_read_only($default_id)) {
		print "btrfs_is_subvolume_read_only() - PASSED!\n";
	} else {
		print "btrfs_is_subvolume_read_only() - FAILED!\n";
	}

	# The restore snapshot type must be write-able - check if it is.
	if (&btrfs_is_subvolume_read_only($restore_id)) {
		print "btrfs_create_snapshot() - Type: restore - created a read-only snapshot - FAILED!\n";
	} else {
		print "btrfs_create_snapshot() - Type: restore - created a write-able snapshot - PASSED!\n";
	}

	# Try to obtain the current default subvolume value.
	my $default_subvol = &btrfs_get_default_subvolume();

	# Check if we got an ID.
	if ($default_subvol) {
		print "btrfs_get_default_subvolume() - Got: $default_subvol - PASSED!\n";
	} else {
		print "btrfs_get_default_subvolume() - FAILED!\n";
	}

	# Try to obtain the current active subvolume.
	my $active_subvol = &btrfs_get_active_subvolume();

	# Check if we got an ID.
	if ($active_subvol) {
		print "btrfs_get_active_subvolume() - Got: $active_subvol - PASSED!\n";
	} else {
		print "btrfs_get_active_subvolume() - FAILED!\n";
	}

	# Try to set a new default subvolume and set it back afterwards,
	# if we obtained the current default subvolume before.
	unless ($default_subvol) {
		print "btrfs_set_default_subvolume() - SKIPPED!\n";
	} else {
		# Call function to set a new default subvolume.
		my $return = &btrfs_set_default_subvolume($default_id);
		my $tmp = &btrfs_get_default_subvolume();

		# Check if grabbed new default subvolume id is the same than the
		# set one.
		if ($tmp eq $default_id) {
			print "btrfs_set_default_subvolume() - PASSED!\n";

			# Set the defaul subvolume back to origin one.
			$return = &btrfs_set_default_subvolume($default_subvol);
		} else {
			print "btrfs_set_default_subvolume() - FAILED!\n";
		}
	}

	# Get a list of all subvolumes.
	my $snapshots = &btrfs_list_snapshots();

	if ($snapshots) {
		print "ListSnapshots - PASSED!\n";
	} else {
		print "ListSnapshots - FAILED!\n";
	}

	# Dereference and loop through the array of snapshots.
	foreach my $snapshot (@{$snapshots}) {
		my ($id, $type, $pre, $timestamp, $user, $comment, $cleanup) = @{$snapshot};

		# Skip snapshots without our test comment.
		next unless ($comment eq $test_comment);

		# Add the test snapshot to the array of snapshots to delete.
		push(@delete_snapshots, $id);
	}

	# Call the function to delete the test snapshots.
	my $return = &btrfs_delete_snapshot(@delete_snapshots);
}

&testsuite();
