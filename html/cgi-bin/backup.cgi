#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2013  IPFire Team  <info@ipfire.org>                     #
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
use File::Copy;
use File::Basename;
use POSIX ();

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";
require "${General::swroot}/filesystem-functions.pl";

use UI::Form;
use UI::Table;

my %mainsettings = ();
my %cgiparams=();
my $errormessage = "";
my @notice = ();
my $reboot = 0;
my $emergency = 0;
my $root_is_btrfs = "";
my $default_subvol = "";
my $active_subvol = "";
my @backups = "";
my @backupisos = "";

$a = new CGI;

&General::readhash("${General::swroot}/main/settings", \%mainsettings);

$cgiparams{'ACTION'} = '';
$cgiparams{'FILE'} = '';
$cgiparams{'UPLOAD'} = '';
$cgiparams{'BACKUPLOGS'} = '';
$cgiparams{'ID'} = '';
$cgiparams{'SNAPSHOT_NAME'} = '';

&Header::getcgihash(\%cgiparams);

# Snapshots are only supported on a BTRFS with the new layout.
if (&Filesystem::has_snapshots()) {
	$root_is_btrfs = "True";

	# Get the default and the active subvolume.
	$default_subvol = &Filesystem::btrfs_get_default_subvolume();
	$active_subvol = &Filesystem::btrfs_get_active_subvolume();

	# Check if the active subvolume is in read-only mode. This only happens when a
	# snapshot has been selected in the boot menu to repair a system that does not start.
	if (&Filesystem::btrfs_is_subvolume_read_only($active_subvol)) {
		$emergency = 1;
		push(@notice, sprintf(_('Emergency Mode: The system has been started from the read-only snapshot #%s. Any changes will be lost when the system is rebooted or powered off. Use "Roll Back to this Snapshot" to continue working from a snapshot permanently.'), $active_subvol));
	}
}

############################################################################################################################
################################################ Workaround for Directories ################################################

&General::system("/usr/local/bin/backupctrl", "makedirs") unless ( -e '/var/ipfire/backup/addons/backup') ;

############################################################################################################################
############################################## System calls ohne Http Header ###############################################

if ($cgiparams{'ACTION'} eq "download") {
		my $file = &sanitise_file($cgiparams{'FILE'});
		exit(1) unless defined($file);

		&Header::send_file($file) or die "Unable to open $file: $!";
		exit(0);
} elsif ($cgiparams{'ACTION'} eq "downloadiso") {
		my $file = &sanitise_file($cgiparams{'FILE'});
		exit(1) unless defined($file);

		&Header::send_file($file) or die "Unable to open $file: $!";
		exit(0);
} elsif ($cgiparams{'ACTION'} eq "downloadaddon") {
		my $file = &sanitise_file($cgiparams{'FILE'});
		exit(1) unless defined($file);

		&Header::send_file($file) or die "Unable to open $file: $!";
		exit(0);
} elsif ( $cgiparams{'ACTION'} eq "restore") {
		my $upload = $a->param("UPLOAD");
		open UPLOADFILE, ">/tmp/restore.ipf";
		binmode $upload;
		while ( <$upload> ) {
		print UPLOADFILE;
		}
		close UPLOADFILE;
		&General::system("/usr/local/bin/backupctrl", "restore");
}
elsif ( $cgiparams{'ACTION'} eq "restoreaddon" )
{
    chomp($cgiparams{'UPLOAD'});
    # we need to fix cause IE7 gives the full path and FF only the filename
    my @temp = split(/[\\\/]/,$cgiparams{'UPLOAD'});

	# The filename must not contain any paths and has to be an add-on backup
	if ($temp[$#temp] !~ /^\w[\w\.\-]*\.ipf\z/) {
		$errormessage = _('Invalid Input');
	} else {
		my $upload = $a->param("UPLOAD");
		open(UPLOADFILE, ">", "/tmp/" . $temp[$#temp]);
		binmode $upload;
		while ( <$upload> ) {
		print UPLOADFILE;
		}
		close UPLOADFILE;
		&General::system("/usr/local/bin/backupctrl", "restoreaddon", $temp[$#temp]);
	}
}

#
## Snapshot handling
#
if ($cgiparams{'ACTION'} eq "createsnapshot") {
	# Store the given snapshot name in a nice acessible variable.
	my $snapshot_name = $cgiparams{'SNAPSHOT_NAME'};

	# Abort if the filesystem does not contain a BTRFS.
	unless ($root_is_btrfs) {
		$errormessage = _('Snapshots are not supported on this system.');

	# Check for empty input.
	} elsif ($snapshot_name eq "") {
		$errormessage = _('Empty snapshot name.');

	# Check allowed characters.
	} elsif ($snapshot_name !~ /^[A-Za-z0-9_\-]+$/) {
		$errormessage = _('Invalid characters used - Allowed are letters, numbers, hyphens and underscores.');
	}

	# Go further if no error occurs.
	unless ($errormessage) {
		# Create the snapshot.
		my $id = &Filesystem::btrfs_create_snapshot($snapshot_name);

		# Return an error if the snapshot could not be created.
		unless ($id) {
			$errormessage = _('An error occurred - The snapshot could not be created.') . (&Filesystem::snapperd_error() ? " (" . &Header::escape(&Filesystem::snapperd_error()) . ")" : "");
		}
	}

} elsif ($cgiparams{'ACTION'} eq "restoresnapshot") {
	my $id;

	# Check if our root contains a BTRFS.
	unless ($root_is_btrfs) {
		$errormessage = _('Snapshots are not supported on this system.');

	# Check if an ID has been passed.
	} elsif (! $cgiparams{'ID'}) {
		$errormessage = _('No snapshot ID has been given.');

	# Check if the given ID is valid.
	} elsif ($cgiparams{'ID'} !~ /^[0-9]+$/) {
		$errormessage = _('An invalid snapshot ID has been passed.');
	}

	# Keep the system that is running now, so that it is possible to go back to it
	unless ($errormessage) {
		$errormessage = &backup_running_system($cgiparams{'ID'});
	}

	# Go further if no error occurs.
	unless ($errormessage) {
		# Name the copy after the ID, unless the snapshot has a description.
		my $name = $cgiparams{'ID'};

		# Search for the snapshot that is going to be restored.
		foreach my $snapshot (@{ &Filesystem::btrfs_list_snapshots() || [] }) {
			my ($snapshot_id, $type, $pre, $timestamp, $user, $comment, $cleanup) = @{$snapshot};

			# Skip all other snapshots.
			next unless ($snapshot_id eq $cgiparams{'ID'});

			# Use the description of the snapshot.
			$name = $comment if ($comment ne "");

			last;
		}

		# Set same description as the snapper CLI does.
		my $description = "Write-able copy of #" . "$name";

		# Create a write-able snapshot of the given ID with the set description.
		$id = &Filesystem::btrfs_create_snapshot($description, "restore", $cgiparams{'ID'});

		# Check if the function returned an ID.
		unless ($id) {
			$errormessage = _('An error occurred - The snapshot could not be created.') . (&Filesystem::snapperd_error() ? " (" . &Header::escape(&Filesystem::snapperd_error()) . ")" : "");
		}
	}

	# Set the new ID as default subvolume, if there was no error.
	unless ($errormessage) {
		my $ret = &Filesystem::btrfs_set_default_subvolume($id);

		# Return error if the default subvolume could not be set.
		$errormessage = "ERROR: " . &Header::escape($ret) if ($ret);
	}

	# Display a notice about rebooting the system if nothing went wrong.
	unless ($errormessage) {
		push(@notice, _('Please reboot the system to continue from the selected snapshot.'));

		$reboot = 1;
	}

} elsif ($cgiparams{'ACTION'} eq "activatesnapshot") {
	# Check if our root contains a BTRFS.
	unless ($root_is_btrfs) {
		$errormessage = _('Snapshots are not supported on this system.');

	# Check if an ID has been passed.
	} elsif (! $cgiparams{'ID'}) {
		$errormessage = _('No snapshot ID has been given.');

	# Check if the given ID is valid.
	} elsif ($cgiparams{'ID'} !~ /^[0-9]+$/) {
		$errormessage = _('An invalid snapshot ID has been passed.');

	# Read-only snapshots have to be copied by rolling back to them.
	} elsif (&Filesystem::btrfs_is_subvolume_read_only($cgiparams{'ID'})) {
		$errormessage = _('Only writable snapshots can be used directly.');
	}

	# Keep the system that is running now, so that it is possible to go back to it
	unless ($errormessage) {
		$errormessage = &backup_running_system($cgiparams{'ID'});
	}

	# Set the snapshot as default subvolume, if there was no error.
	unless ($errormessage) {
		my $ret = &Filesystem::btrfs_set_default_subvolume($cgiparams{'ID'});

		# Return error if the default subvolume could not be set.
		$errormessage = "ERROR: " . &Header::escape($ret) if ($ret);
	}

	# Display a notice about rebooting the system if nothing went wrong.
	unless ($errormessage) {
		push(@notice, _('Please reboot the system to continue from the selected snapshot.'));

		$reboot = 1;
	}

} elsif ($cgiparams{'ACTION'} eq "deletesnapshot") {
	# Check if our root contains a BTRFS.
	unless ($root_is_btrfs) {
		$errormessage = _('Snapshots are not supported on this system.');

	# Check if an ID has been passed.
	} elsif (! $cgiparams{'ID'}) {
		$errormessage = _('No snapshot ID has been given.');

	# Check if the given ID is valid.
	} elsif ($cgiparams{'ID'} !~ /^[0-9]+$/) {
		$errormessage = _('An invalid snapshot ID has been passed.');

	# Check if the given ID is the default snapshots one.
	} elsif ($cgiparams{'ID'} eq $default_subvol) {
		$errormessage = _('The default snapshot cannot be deleted.');

	# Check if the given ID is the active snapshots one.
	} elsif ($cgiparams{'ID'} eq $active_subvol) {
		$errormessage = _('The currently active snapshot cannot be deleted.');
	}

	# Go further if there are no errors.
	unless ($errormessage) {
		# Call function and delete the snapshot.
		my $ret = &Filesystem::btrfs_delete_snapshot($cgiparams{'ID'});

		# Return error if the snapshot could not be deleted.
		$errormessage = "ERROR: " . &Header::escape($ret) if ($ret);
	}
}

&Header::showhttpheaders();

&Header::openpage(_('Backup'), 1, "");

&Header::errorbox($errormessage);

# Reference to the list of all known snapshots.
my $snapshots;

# The default snapshot might have been changed above
$default_subvol = &Filesystem::btrfs_get_default_subvolume() if ($root_is_btrfs);

# Only fetch the snapshots in case root is formated with BTRFS.
if ($root_is_btrfs) {
	$snapshots = &Filesystem::btrfs_list_snapshots();

	# Add a note if the snapshots could not be fetched.
	unless ($snapshots) {
		push(@notice, _('The snapshot service is not available.'));
	}
}

&Header::warningbox(@notice);

# Offer to reboot after another snapshot has been chosen
if ($reboot) {
	&Header::openbox('100%', 'left', _('Reboot'));

	print "<p>" . _('The selected snapshot is used after the system has been rebooted.') . "</p>\n";

	print UI::Form::button_bar(
		{ label => _('Reboot'), name => undef, action => '/cgi-bin/shutdown.cgi', hidden => { ACTION => "REBOOT" } },
	);

	&Header::closebox();
}

############################################################################################################################
################################################### Default System calls ###################################################

if ( $cgiparams{'ACTION'} eq "backup" )
{
	if ( $cgiparams{'BACKUPLOGS'} eq "include" ) {
		&General::system("/usr/local/bin/backupctrl", "include");
	} elsif ( $cgiparams{'BACKUPLOGS'} eq "exclude" ) {
		&General::system("/usr/local/bin/backupctrl", "exclude");
	} elsif ( $cgiparams{'BACKUPLOGS'} eq "iso" ) {
		&General::system_background("/usr/local/bin/backupctrl", "iso");
	}
}
if ( $cgiparams{'ACTION'} eq "addonbackup" )
{
	# Exit if there is any dots or slashes in the addon name
	exit(1) if ($cgiparams{'ADDON'} =~ /(\.|\/)/);

	# Check if the addon exists
	exit(1) unless (-e "/var/ipfire/backup/addons/includes/$cgiparams{'ADDON'}");

	&General::system("/usr/local/bin/backupctrl", "addonbackup", "$cgiparams{'ADDON'}");
}
elsif ( $cgiparams{'ACTION'} eq "delete" )
{
	my $file = &sanitise_file($cgiparams{'FILE'});
	exit(1) unless defined($file);

	&General::system("/usr/local/bin/backupctrl", "$file");
}

############################################################################################################################
############################################ Backups des Systems erstellen #################################################


@backups = map { basename($_) } glob("/var/ipfire/backup/*.ipf");
@backupisos = map { basename($_) } glob("/var/tmp/backupiso/*.iso");

&Header::openbox('100%', 'center', );

my @logs = (
	[ "include", _('Include Log Files') ],
	[ "exclude", _('Exclude Log Files') ],
);

my $MACHINE=(POSIX::uname())[4];
if (( $MACHINE =~ "x86_64" )) {
	push(@logs, [ "iso", _('Generate ISO') ]);
}

my $form = UI::Form->new(hidden => { ACTION => "backup" });

$form->select("BACKUPLOGS", _('Logs'), value => "exclude", options => \@logs);

$form->submit(_('Backup'), name => undef);

print $form->render();

&Header::closebox();

############################################################################################################################
################################################### BTRFS snapshots ########################################################

# Only show the snapshots in case root is formated with BTRFS and they could be fetched
if ($snapshots) {
	my $table = UI::Table->new(
		columns => [
			{ title => "", html => 1, class => "action" },
			{ title => _('Date'), html => 1, class => "action" },
			{ title => _('Description') },
		],
		legend => 0,
	);

	foreach my $snapshot (@{$snapshots}) {
		my ($id, $type, $pre, $timestamp, $user, $comment, $cleanup) = @{$snapshot};

		# Skip the returned "current" entry
		next if ($comment eq "current");

		# The description is free text and must not be interpreted as HTML
		$comment = &Header::escape($comment);

		# Show which snapshot is running and which one is started next
		my @states = ();

		push(@states, &Header::icon("led-green", title => _('Running now'))) if ($id eq $active_subvol);
		push(@states, &Header::icon("play", title => _('Starts after the next reboot'))) if ($id eq $default_subvol);

		# Show which snapshots are read-only and which ones can be written to
		my $read_only = &Filesystem::btrfs_is_subvolume_read_only($id);

		push(@states, $read_only ? &Header::icon("lock", title => _('Read-only')) : &Header::icon("lock-open", title => _('Writable')));

		# Writable snapshots can be used directly
		my $activate = undef;

		if (!$read_only && $id ne $default_subvol) {
			$activate = { action => 'activatesnapshot', image => 'wakeup', title => _('Use this Snapshot'), hidden => { ID => $id } };
		}

		# The default and the active snapshot cannot be deleted
		my $delete = undef;

		unless ($id eq $default_subvol || $id eq $active_subvol) {
			$delete = { action => 'deletesnapshot', image => 'delete', title => _('Delete Snapshot'), hidden => { ID => $id } };
		}

		# The date is not wrapped, so that the description gets the rest of the space
		my $date = &Header::escape(POSIX::strftime('%Y-%m-%d %H:%M:%S', localtime($timestamp)));
		$date =~ s/ /&nbsp;/g;

		$table->add_row([
			join(" ", @states),
			$date,
			$comment,
		],
			actions => [
				$activate,
				{ action => 'restoresnapshot', image => 'undo', title => _('Roll Back to this Snapshot'), hidden => { ID => $id } },
				$delete,
			],
			class => ($id eq $active_subvol) ? "is-success" : undef,
		);
	}

	&Header::openbox('100%', 'center', _('Snapshots'));

	print $table->render();

	print &Header::legend(
		[ "led-green", _('Running now') ],
		[ "play", _('Starts after the next reboot') ],
		[ "lock", _('Read-only') ],
		[ "lock-open", _('Writable') ],
		[ "wakeup", _('Use this Snapshot') ],
		[ "undo", _('Roll Back to this Snapshot') ],
		"delete",
	);

	print "<p>" . _('Snapshots are points in history and are never changed. "Roll Back to this Snapshot" saves the system that is running now as a new snapshot and then continues from a writable copy of the selected one after the next reboot, so that it is always possible to go back.') . "</p>\n";
	print "<p>" . _('If the system does not start any more, a snapshot can be selected in the boot menu. Those snapshots are read-only, the system starts in an emergency mode and all changes are lost when it is rebooted. Use it to repair the system, then roll back to the snapshot here.') . "</p>\n";

	my $snapshot_form = UI::Form->new(hidden => { ACTION => "createsnapshot" });
	$snapshot_form->text("SNAPSHOT_NAME", _('Name'));
	$snapshot_form->submit(_('Create'), name => undef);

	print $snapshot_form->render();

	&Header::closebox();
}

############################################################################################################################
############################################ Backups des Systems downloaden ################################################

my $table = UI::Table->new(
	columns => [
		{ align => "center", html => 1 },
	],
);

foreach (@backups){
if ( $_ !~ /ipf$/){next;}
chomp($_);
my $Datei = "/var/ipfire/backup/".$_;
my @Info = stat($Datei);
my $Size = &General::format_bytes($Info[7]);
$table->add_row([ sprintf(_('Backup from %s, size %s'), qq{<strong>} . &Header::escape($_) . qq{</strong>}, $Size) ],
	actions => [
		{ action => 'download', image => 'package', title => _('Download'), hidden => { FILE => $_ } },
		{ action => 'delete', image => 'delete', title => _('Delete'), hidden => { FILE => $_ } },
	],
);
}
foreach (@backupisos){
if ( $_ !~ /iso$/){next;}
chomp($_);
my $Datei = "/var/tmp/backupiso/".$_;
my @Info = stat($Datei);
my $Size = &General::format_bytes($Info[7]);
$table->add_row([ sprintf(_('Backup from %s, size %s'), qq{<strong>} . &Header::escape($_) . qq{</strong>}, $Size) ],
	actions => [
		{ action => 'downloadiso', image => 'package', title => _('Download'), hidden => { FILE => $_ } },
		{ action => 'delete', image => 'delete', title => _('Delete'), hidden => { FILE => $_ } },
	],
);
}

# Don't show an empty box
if ($table->rows()) {
	&Header::openbox('100%', 'center', _('Backups'));
	print $table->render();
	&Header::closebox();
}

############################################################################################################################
############################################# Backups von Addons erstellen #################################################

my @addonincluds = map { basename($_) } glob("/var/ipfire/backup/addons/includes/*");
my %addons = map { basename($_, ".ipf") => '' } glob("/var/ipfire/backup/addons/backup/*.ipf");

$table = UI::Table->new(
	columns => [
		{ align => "center", html => 1 },
	],
);

foreach (@addonincluds){
chomp($_);
delete $addons{$_};
my $Datei = "/var/ipfire/backup/addons/backup/".$_.".ipf";
my @Info = stat($Datei);
my $Size = &General::format_bytes($Info[7]);

my $backup = { action => 'addonbackup', image => 'save', title => _('Backup'), hidden => { ADDON => $_ } };

if ( -e $Datei ){
	$table->add_row([ sprintf(_('Backup from %s, size %s, date %s'), qq{<strong>} . &Header::escape($_) . qq{</strong>}, $Size, scalar(localtime($Info[9]))) ],
		actions => [
			{ action => 'downloadaddon', image => 'package', title => _('Download'), hidden => { FILE => "$_.ipf" } },
			{ action => 'delete', image => 'delete', title => _('Delete'), hidden => { FILE => "$_.ipf" } },
			$backup,
		],
	);
}
else{
	$table->add_row([ sprintf(_('Backup from %s'), qq{<strong>} . &Header::escape($_) . qq{</strong>}) ],
		actions => [ undef, undef, $backup ],
	);
}
}
foreach (keys(%addons)){
chomp($_);
my $Datei = "/var/ipfire/backup/addons/backup/".$_.".ipf";
my @Info = stat($Datei);
my $Size = &General::format_bytes($Info[7]);
$table->add_row([ sprintf(_('Backup from %s, size %s, date %s'), qq{<strong>} . &Header::escape($_) . qq{</strong>}, $Size, scalar(localtime($Info[9]))) ],
	actions => [
		{ action => 'downloadaddon', image => 'package', title => _('Download'), hidden => { FILE => "$_.ipf" } },
		{ action => 'delete', image => 'delete', title => _('Delete'), hidden => { FILE => "$_.ipf" } },
	],
);
}

if ($table->rows()) {
	&Header::openbox('100%', 'center', _('Add-ons'));
	print $table->render();
	&Header::closebox();
}

############################################################################################################################
####################################### Backups des Systems wiederherstellen ###############################################

&Header::openbox('100%', 'center', _('Restore'));

# The text is one paragraph, which the browser wraps
my $text = _('Import your main backup first and then the backup(s) of the add-on configuration(s).<br>Only the backed up add-on configuration file(s) will be restored, not the installed add-ons!<br>Also make sure that the backups keep their original file names.');
$text =~ s/<br\s*\/?>/ /g;

print "<p class='has-text-danger'>$text</p>\n";

$form = UI::Form->new(hidden => { ACTION => "restore", FILE => "" });
$form->file("UPLOAD", _('Backup'), size => 50);
$form->submit(_('Restore'), name => undef);

print $form->render();

$form = UI::Form->new(hidden => { ACTION => "restoreaddon", FILE => "" });
$form->file("UPLOAD", _('Add-on Backup'), size => 50);
$form->submit(_('Restore'), name => undef);

print $form->render();

&Header::closebox();
&Header::closepage();

sub sanitise_file() {
	my $file = shift;

	# Filenames cannot contain any slashes
	return undef if ($file =~ /\//);

	# File must end with .ipf or .iso
	return undef unless ($file =~ /\.(ipf|iso)$/);

	# Convert to absolute path
	if (-e "/var/ipfire/backup/$file") {
		return "/var/ipfire/backup/$file";
	} elsif (-e "/var/ipfire/backup/addons/backup/$file") {
		return "/var/ipfire/backup/addons/backup/$file";
	} elsif (-e "/var/tmp/backupiso/$file") {
		return "/var/tmp/backupiso/$file";
	}

	# File does not seem to exist
	return undef;
}

#
## Saves the system that is running now as a snapshot, before the system is
## switched to another snapshot - like "snapper rollback" does.
##
## The ID of the snapshot that is going to be used has to be passed.
##
## Returns an error message, or nothing on success.
#
sub backup_running_system ($) {
	my ($chosen) = @_;

	# Nothing has to be saved if the system is not being changed
	return if ($chosen eq $active_subvol);

	# A read-only snapshot is already saved and the changes in memory are not kept
	return if ($emergency);

	my $description = "Rollback backup of #" . $active_subvol;

	my $id = &Filesystem::btrfs_create_snapshot($description, "current");

	return _('An error occurred - The running system could not be saved as a snapshot.') . (&Filesystem::snapperd_error() ? " (" . &Header::escape(&Filesystem::snapperd_error()) . ")" : "") unless ($id);

	return;
}
