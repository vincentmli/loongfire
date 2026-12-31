#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2005-2025  IPFire Team  <info@ipfire.org>                     #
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

use UI::Form;
use UI::Table;
use UI::Validate;

my %sambasettings = ();
my %cgisettings = ();
my %netsettings = ();
my %mainsettings = ();
my $message = "";
my $errormessage = "";

my $userentry = "";
my @user = ();
my @userline = ();
my $userfile = "${General::swroot}/samba/private/smbpasswd";

my $defaultoption= "[My Share]\npath = \ncomment = Share - Public Access\nbrowseable = yes\nwriteable = yes\ncreate mask = 0644\ndirectory mask = 0755\npublic = yes\nforce user = samba";
my %shares = &config("${General::swroot}/samba/shares");

&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

############################################################################################################################
#################################### Initialisierung von Samba Variablen fr global Settings ###############################

$sambasettings{'WORKGRP'} = uc($mainsettings{'DOMAINNAME'});
$sambasettings{'ROLE'} = 'standalone';
$sambasettings{'REMOTEANNOUNCE'} = '';
$sambasettings{'REMOTESYNC'} = '';
$sambasettings{'GUESTACCOUNT'} = 'samba';
$sambasettings{'MAPTOGUEST'} = 'Bad User';
$sambasettings{'ENCRYPTION'} = 'optional';
### Values that have to be initialized
$sambasettings{'ACTION'} = '';
my $LOGLINES = '50';

############################################################################################################################

&General::readhash("${General::swroot}/samba/settings", \%sambasettings);

# Hook to regenerate the configuration files.
if ($ENV{"REMOTE_ADDR"} eq "") {
	&writeconfiguration();
	exit(0);
}

&Header::showhttpheaders();

# The guest account cannot be changed on this page
my $guestaccount = $sambasettings{'GUESTACCOUNT'};

&Header::getcgihash(\%sambasettings);
$sambasettings{'GUESTACCOUNT'} = $guestaccount;
delete $sambasettings{'__CGI__'};delete $sambasettings{'x'};delete $sambasettings{'y'};

&Header::openpage('Samba', 1, '');

############################################################################################################################
############################################# Samba Rootskript aufrufe fr SU-Actions #######################################

if ($sambasettings{'ACTION'} eq 'smbuserdisable'){&General::system("/usr/local/bin/sambactrl", "smbuserdisable", "$sambasettings{'NAME'}");}
if ($sambasettings{'ACTION'} eq 'smbuserenable'){&General::system("/usr/local/bin/sambactrl", "smbuserenable", "$sambasettings{'NAME'}");}
if ($sambasettings{'ACTION'} eq 'smbuseradd') {
	my $error = &sambactrl_error("smbuseradd", $sambasettings{'USERNAME'}, $sambasettings{'PASSWORD'});
	$errormessage = $error if ($error);
}
if ($sambasettings{'ACTION'} eq 'smbchangepw') {
	my $error = &sambactrl_error("smbchangepw", $sambasettings{'USERNAME'}, $sambasettings{'PASSWORD'});
	$errormessage = $error if ($error);
}
if ($sambasettings{'ACTION'} eq 'smbrestart'){&General::system("/usr/local/bin/sambactrl", "smbrestart");}
if ($sambasettings{'ACTION'} eq 'smbstart'){&General::system("/usr/local/bin/sambactrl", "smbstart");}
if ($sambasettings{'ACTION'} eq 'smbstop'){&General::system("/usr/local/bin/sambactrl", "smbstop");}
if ($sambasettings{'ACTION'} eq 'smbreload'){&General::system("/usr/local/bin/sambactrl", "smbreload");}
if ($sambasettings{'ACTION'} eq 'join') {
	$message .= &joindomain($sambasettings{'USERNAME'}, $sambasettings{'PASSWORD'});
}

# The action of a share that has been rejected (the form is shown again)
my $share_error = '';

# Whether a directory permission change failed and the form is shown again
my $permission_failed = 0;

# The share options are free text, but they must start with the
# section of the share and must not open any further sections.
if ($sambasettings{'ACTION'} =~ /^smbshare(add|change)\z/) {
	my @sections = ($sambasettings{'SHAREOPTION'} =~ m/^\s*\[/mg);

	if ($sambasettings{'SHAREOPTION'} !~ m/\A\s*\[[^\[\]\r\n]+\]/ || scalar(@sections) != 1) {
		$errormessage = _('Invalid Input');
		&UI::Validate::mark("SHAREOPTION");
		$share_error = $sambasettings{'ACTION'};
		$sambasettings{'ACTION'} = '';
	}
}

# Only existing shares can be changed or deleted
if ($sambasettings{'ACTION'} =~ /^smbshare(change|del)\z/) {
	unless (exists $shares{$sambasettings{'NAME'}}) {
		$errormessage = _('Invalid Input');
		$sambasettings{'ACTION'} = '';
	}
}

if ($sambasettings{'ACTION'} eq 'smbshareadd') {
	$shares{'xvx'} = $sambasettings{'SHAREOPTION'};
	&save("shares");

	# Reload configuration
	%shares = config("${General::swroot}/samba/shares");
}

if ($sambasettings{'ACTION'} eq 'smbsharedel') {
	delete $shares{$sambasettings{'NAME'}};
	&save("shares");

	# Reload configuration
	%shares = config("${General::swroot}/samba/shares");
}

if ($sambasettings{'ACTION'} eq 'smbsharechange') {
	$shares{$sambasettings{'NAME'}} = $sambasettings{'SHAREOPTION'};
	&save("shares");

	# Reload configuration
	%shares = config("${General::swroot}/samba/shares");
}

# Change ownership and permissions of an existing share directory
if ($sambasettings{'ACTION'} eq 'smbsharechmod') {
	$permission_failed = 1;

	my $share_name = $sambasettings{'NAME'};
	my $path;

	if (!defined($share_name) || !exists($shares{$share_name})) {
		$errormessage = _('Invalid Input');
	} else {
		my $parsed = &_parse_share_options($shares{$share_name});
		$path = &_normalise_share_path($parsed->{'path'});
	}

	my $owner = $sambasettings{'OWNER'} // '';
	my $group = $sambasettings{'GROUP'} // '';
	my $mode = $sambasettings{'MODE'} // '';
	my $recursive = (($sambasettings{'RECURSIVE'} // '') eq 'on');

	if ($errormessage eq '') {
		if (!defined($path)) {
			$errormessage = _('The directory permissions can only be changed for shares below /mnt or /var/ipfire/samba.');
		} elsif ($path eq '/mnt' || $path eq '/var/ipfire/samba') {
			$errormessage = _('Refusing to change the permissions of the share root.');
		} elsif ($owner !~ /\A[A-Za-z0-9_-]+\z/ || !getpwnam($owner)) {
			$errormessage = sprintf(_('Unknown user: %s'), $owner);
		} elsif ($group !~ /\A[A-Za-z0-9_-]+\z/ || !getgrnam($group)) {
			$errormessage = sprintf(_('Unknown group: %s'), $group);
		} elsif ($mode !~ /\A[0-7]{3,4}\z/ || oct($mode) > 0777) {
			$errormessage = _('Invalid directory mode. Use an octal mode between 0000 and 0777.');
		} else {
			my @command = ("/usr/local/bin/sambactrl", "smbsharechmod", $path, $owner, $group, $mode);
			push(@command, "recursive") if ($recursive);

			my @output = &General::system_output({ stderr => 1 }, @command);
			my $status = $? >> 8;

			if ($status != 0) {
				my $result = join(" ", map { chomp; $_ } @output);
				$result =~ s/\s+/ /g;
				$result =~ s/^\s+|\s+$//g;
				$result = "unknown error" if ($result eq '');
				$errormessage = sprintf(_('Could not update the directory permissions: %s'), $result);
			} else {
				$message .= ($message ? "\n" : "") . "Updated ownership and permissions of '$path' to $owner:$group ($mode).";
				$permission_failed = 0;
				$sambasettings{'ACTION'} = '';
			}
		}
	}

	# Show the edit page again if the action failed
	$sambasettings{'ACTION'} = 'sharechange' if ($permission_failed);
}

# Create the configured share directory if it does not exist yet.
if ($sambasettings{'ACTION'} eq 'smbshareadd'
		|| $sambasettings{'ACTION'} eq 'smbsharechange') {
	my $dir_message = &ensure_share_directory($sambasettings{'SHAREOPTION'});

	if ($dir_message) {
		$message .= "\n" if ($message);
		$message .= $dir_message;
	}
}

############################################################################################################################
########################################### Samba Benutzer oder PC l�chen #################################################

if ($sambasettings{'ACTION'} eq 'userdelete') {
	my $error = &sambactrl_error("smbuserdelete", $sambasettings{'NAME'});
	$errormessage = $error if ($error);
}

############################################################################################################################
##################################### Umsetzen der Werte von Checkboxen und Dropdowns ######################################

############################################################################################################################
##################################### Schreiben settings und bersetzen fr smb.conf #######################################

my @rules = (
	# The values which are offered as drop-downs
	"ROLE"           => { type => "one_of", choices => [ "standalone", "member" ], required => 1,
		message => _('Invalid Input') },
	"ENCRYPTION"     => { type => "one_of", choices => [ "optional", "desired", "required" ], required => 1,
		message => _('Invalid Input') },
	"MAPTOGUEST"     => { type => "one_of", choices => [ "Bad User", "Bad Password" ], required => 1,
		message => _('Invalid Input') },

	# The text fields are written into smb.conf and must not
	# contain any line breaks.
	"WORKGRP"        => { type => "pattern", pattern => '[^\r\n]*', message => _('Invalid Input') },
	"REMOTEANNOUNCE" => { type => "pattern", pattern => '[^\r\n]*', message => _('Invalid Input') },
	"REMOTESYNC"     => { type => "pattern", pattern => '[^\r\n]*', message => _('Invalid Input') },
);

if ($sambasettings{'ACTION'} eq _('Save')) {
	$errormessage = (&UI::Validate::check(\%sambasettings, \@rules))[0] // "";
}

if ($sambasettings{'ACTION'} eq _('Save') && !$errormessage) {
	&General::writehash("${General::swroot}/samba/settings", \%sambasettings);

	# Write configuration to file
	&writeconfiguration();

	&General::system("/usr/local/bin/sambactrl", "smbreload");
}

# After an error the form shows what has been entered
unless ($sambasettings{'ACTION'} eq _('Save') && $errormessage) {
	&General::readhash("${General::swroot}/samba/settings", \%sambasettings);
}


&Header::errorbox($errormessage);

if ($message) {
	$message = &Header::escape($message);
	$message =~ s/\n/<br>/g;

	&Header::openbox('100%', 'left', _('Messages'));
	print "$message\n";
	&Header::closebox();
}

############################################################################################################################
########################################## Aktivieren von Checkboxen und Dropdowns #########################################

if ( $sambasettings{'MAPTOGUEST'} eq "Never" ) {
	$sambasettings{'MAPTOGUEST'}="Bad User";
}

############################################################################################################################
################################### Aufbau der HTML Seite fr globale Sambaeinstellungen ###################################

&Header::opensection();

&Header::ServiceStatus({
	_('NetBIOS Nameserver Daemon') => {
		"process" => "nmbd",
	},

	_('SMB Daemon') => {
		"process" => "smbd",
	},

	_('Winbind Daemon') => {
		"process" => "winbindd",
	},
});

print UI::Form::button_bar(
	{ label => _('Enable'),  name => undef, hidden => { ACTION => "smbstart" } },
	{ label => _('Disable'), name => undef, hidden => { ACTION => "smbstop" } },
	{ label => _('Restart'), name => undef, hidden => { ACTION => "smbrestart" } },
);

&Header::closesection();

&Header::openbox('100%', 'center', _('Samba'));

my $form = UI::Form->new(values => \%sambasettings, title => _('Basic Options'),
	hidden => { ACTION => _('Save') }, rules => \@rules);

$form->text("WORKGRP", _('Workgroup'));

$form->section(_('Security Options'));

$form->select("ROLE", _('Security'), options => [
	[ "standalone", _('Standalone') ],
	[ "member",     _('Domain Member') ],
]);
$form->select("ENCRYPTION", _('Encryption:'), options => [
	[ "optional", _('Optional') ],
	[ "desired",  _('Desired') ],
	[ "required", _('Required') ],
]);
$form->select("MAPTOGUEST", _('Map to Guest'), options => [ "Bad User", "Bad Password" ]);

$form->section(_('Network Options'));

$form->text("REMOTEANNOUNCE", _('Remote Announce'));
$form->text("REMOTESYNC", _('Remote Browse Sync'));

$form->submit(_('Save'), name => undef);

print $form->render();

&Header::closebox();

############################################################################################################################
########################################## Benutzerverwaltung fr Usersecurity #############################################

if ($sambasettings{'ROLE'} eq 'standalone') {
	&Header::openbox('100%', 'center', _('User Management'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('User') },
		],
	);

	&General::system("/usr/local/bin/sambactrl", "readsmbpasswd");
	-e "${General::swroot}/samba/private/smbpasswd" or die "Can't read user file: $!";
	my @users = &General::read_file("${General::swroot}/samba/private/smbpasswd", { keep_newlines => 1 });
	&General::system("/usr/local/bin/sambactrl", "locksmbpasswd");

	foreach $userentry (sort @users) {
		@userline = split( /\:/, $userentry);

		my @actions = ();

		if (&is_system_samba_user($userline[0])) {
			# System accounts such as the guest account cannot be changed or deleted
			@actions = (undef, undef, undef);
		} else {
			if ($userline[4] =~ /D/) {
				push(@actions, { action => 'smbuserenable', image => "off", title => _('Activate'), hidden => { NAME => $userline[0] } });
			} else {
				push(@actions, { action => 'smbuserdisable', image => "on", title => _('Deactivate'), hidden => { NAME => $userline[0] } });
			}

			# Machine accounts can't be edited
			if ($userline[0] =~ /\$/) {
				push(@actions, undef);
			} else {
				push(@actions, { action => 'userchangepw', image => "edit", hidden => { NAME => $userline[0] } });
			}

			push(@actions, { action => 'userdelete', image => "delete", hidden => { NAME => $userline[0] } });
		}

		$table->add_row([ $userline[0] ], actions => \@actions);
	}

	print $table->render();

	print UI::Form::button_bar(
		{ label => _('Add User'), name => undef, hidden => { ACTION => "useradd" } },
	);

	if ($sambasettings{'ACTION'} eq 'userchangepw') {
		my $form = UI::Form->new(title => _('Change Passwords'),
			hidden => { ACTION => "smbchangepw" });

		$form->text("USERNAME", _('Username:'), value => $sambasettings{'NAME'}, readonly => 1);
		$form->password("PASSWORD", _('Password:'), value => "samba");

		$form->submit(_('Save'), name => undef);

		# The Back button submits the empty form below to open the main page
		$form->submit(_('Back'), name => undef, form => "samba-return");

		print $form->render();
		print "<form method='get' action='/cgi-bin/samba.cgi' id='samba-return'></form>\n";
	}

	if ($sambasettings{'ACTION'} eq 'useradd') {
		my $form = UI::Form->new(title => _('Add User'),
			hidden => { ACTION => "smbuseradd" });

		$form->text("USERNAME", _('Username:'), value => "user");
		$form->password("PASSWORD", _('Password:'), value => "samba");

		$form->submit(_('Save'), name => undef);

		# The Back button submits the empty form below to open the main page
		$form->submit(_('Back'), name => undef, form => "samba-return");

		print $form->render();
		print "<form method='get' action='/cgi-bin/samba.cgi' id='samba-return'></form>\n";
	}

	&Header::closebox();
}

if ($sambasettings{'ROLE'} eq "member") {
	&Header::openbox('100%', 'center', _('Join a Domain'));

	my $AD_DOMAINNAME = uc($mainsettings{'DOMAINNAME'});

	my $form = UI::Form->new(hidden => { ACTION => "join" });

	$form->row(_('Domain'), &Header::escape($AD_DOMAINNAME));
	$form->text("USERNAME", _('Administrator Username'));
	$form->password("PASSWORD", _('Administrator Password'));

	$form->submit(_('Join Domain'), name => undef);

	print $form->render();

	&Header::closebox();
}

############################################################################################################################
############################################### Verwalten von Freigaben ####################################################

&Header::openbox('100%', 'center', _('Shares'));

my $table = UI::Table->new(
	columns => [
		{ title => _('Share Name') },
	],
);

foreach my $shareentry (sort keys %shares) {
	chomp $shareentry;

	$table->add_row([ $shareentry ], actions => [
		{ action => 'sharechange', image => "edit", hidden => { NAME => $shareentry }, url => "$ENV{'SCRIPT_NAME'}#" . _('Manage Shares') },
		{ action => 'smbsharedel', image => "delete", hidden => { NAME => $shareentry }, url => "$ENV{'SCRIPT_NAME'}#" . _('Manage Shares') },
	]);
}

print $table->render();

print UI::Form::button_bar(
	{ label => _('Add Share'), name => undef, hidden => { ACTION => "shareadd" } },
);

if ($sambasettings{'ACTION'} eq 'shareadd' || $share_error eq 'smbshareadd') {
	my $form = UI::Form->new(title => _('Add Share'),
		hidden => { ACTION => "smbshareadd" });

	$form->textarea("SHAREOPTION", undef, cols => 121, rows => 15,
		value => $share_error ? $sambasettings{'SHAREOPTION'} : $defaultoption);

	$form->submit(_('Save'), name => undef);

	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "samba-return");

	print $form->render();
	print "<form method='get' action='/cgi-bin/samba.cgi' id='samba-return'></form>\n";
}

if ($sambasettings{'ACTION'} eq 'sharechange'
		|| ($share_error eq 'smbsharechange' && exists $shares{$sambasettings{'NAME'}})) {
	my $form = UI::Form->new(title => _('Edit Share'),
		hidden => { ACTION => "smbsharechange", NAME => $sambasettings{'NAME'} });

	$form->textarea("SHAREOPTION", undef, cols => 121, rows => 15,
		value => $share_error ? $sambasettings{'SHAREOPTION'} : $shares{$sambasettings{'NAME'}});

	$form->submit(_('Save'), name => undef);

	# The Back button submits the empty form below to open the main page
	$form->submit(_('Back'), name => undef, form => "samba-return");

	print $form->render();
	print "<form method='get' action='/cgi-bin/samba.cgi' id='samba-return'></form>\n";

	if ($sambasettings{'ACTION'} eq 'sharechange' && exists $shares{$sambasettings{'NAME'}}) {
		&print_share_permissions($sambasettings{'NAME'}, $shares{$sambasettings{'NAME'}},
			$permission_failed, \%sambasettings);
	}
}

&Header::closebox();

############################################################################################################################
############################################### Anzeige des Sambastatus ####################################################

&Header::openbox('100%', 'left', _('Status'));

my $status = join("", &General::system_output({ stderr => 0 }, "/usr/local/bin/sambactrl", "smbstatus"));

print "<small>\n";
&Header::pre($status);
print "</small>\n";

&Header::closebox();

&Header::closepage();

############################################################################################################################
############################################ Subfunktion fr Sambadienste ###################################################

# Runs sambactrl and returns an error message if it failed.
sub sambactrl_error {
	my @output = &General::system_output({ stderr => 1 }, "/usr/local/bin/sambactrl", @_);
	my $status = $? >> 8;

	return '' if ($status == 0);

	my $result = join(" ", map { chomp; $_ } @output);
	$result =~ s/\s+/ /g;
	$result =~ s/^\s+|\s+$//g;

	return $result eq '' ? _('Invalid Input') : $result;
}

# Returns 1 if the account is a system account that must not be managed
# through the Samba user management (e.g. the guest account).
sub is_system_samba_user {
	my ($name) = @_;

	return 1 if (!defined($name) || $name eq '');
	return 1 if (lc($name) eq lc($guestaccount || 'samba'));

	my @pw = getpwnam($name);
	# Stale smbpasswd entries without a Unix account can be removed
	return 0 if (!@pw);

	my @gr = getgrnam('sambauser');
	return 1 if (!@gr);

	return ($pw[3] != $gr[2]) ? 1 : 0;
}

# Shows a form to change the ownership and permissions of an existing share
# directory.
sub print_share_permissions {
	my ($share_name, $share_option, $failed, $submitted) = @_;

	my $parsed = &_parse_share_options($share_option);
	my $path = &_normalise_share_path($parsed->{'path'});

	if (!defined($path) || $path eq '/mnt' || $path eq '/var/ipfire/samba') {
		my $form = UI::Form->new(title => _('Directory Permissions'));
		$form->html("<p>" . &Header::escape(_('The directory permissions can only be changed for shares below /mnt or /var/ipfire/samba.')) . "</p>");
		print $form->render();
		return;
	}

	my @st = lstat($path);
	my $exists = (@st && (($st[2] & 0170000) == 0040000)) ? 1 : 0;

	if (!$exists) {
		my $form = UI::Form->new(title => _('Directory Permissions'));
		$form->row(_('Directory'), &Header::escape($path));
		$form->html("<p>" . &Header::escape(_('The share directory does not exist yet. Save the share first to create it.')) . "</p>");
		print $form->render();
		return;
	}

	my $current_uid = $st[4];
	my $current_gid = $st[5];
	my $current_mode = $st[2] & 07777;
	my $current_owner = getpwuid($current_uid);
	my $current_group = getgrgid($current_gid);

	my $force_user = $parsed->{'force_user'};
	my $default_owner;
	if (defined($force_user) && $force_user ne '' && getpwnam($force_user)) {
		$default_owner = $force_user;
	}
	$default_owner //= defined($current_owner) ? $current_owner : ($guestaccount || 'samba');

	my $default_group = (defined($current_group) && getgrnam($current_group)) ? $current_group : undef;
	if (!defined($default_group)) {
		my @pw = getpwnam($default_owner);
		$default_group = (@pw && getgrgid($pw[3])) ? getgrgid($pw[3]) : ($guestaccount || 'samba');
	}

	my %values = (
		OWNER => $default_owner,
		GROUP => $default_group,
		MODE => sprintf("%04o", $current_mode),
		RECURSIVE => '',
	);

	if ($failed && ref($submitted) eq 'HASH') {
		foreach my $key (keys %values) {
			$values{$key} = $submitted->{$key} if (defined($submitted->{$key}));
		}
	}

	my $form = UI::Form->new(title => _('Directory Permissions'),
		values => \%values,
		hidden => { ACTION => "smbsharechmod", NAME => $share_name });

	$form->row(_('Directory'), &Header::escape($path));
	$form->row(_('Current'), &Header::escape(sprintf(_('Owner %s, group %s, mode %04o'),
		defined($current_owner) ? $current_owner : $current_uid,
		defined($current_group) ? $current_group : $current_gid,
		$current_mode)));

	$form->text("OWNER", _('Owner:'));
	$form->text("GROUP", _('Group:'));
	$form->text("MODE", _('Mode:'), help => _('Octal permissions for the directory, for example 0755.'));
	$form->checkbox("RECURSIVE", _('Recursive:'),
		label_after => _('Apply to all files and directories inside'),
		help => _('Symbolic links are skipped.'));
	$form->html("<p class='help'>" . &Header::escape(_('The create mask and directory mask options only apply to files and directories created by Samba. They do not change existing entries.')) . "</p>");
	$form->submit(_('Save'), name => undef);

	print $form->render();
}

sub config
{
my $file = shift;
my %hash = ();
my $name;

open(my $fh, "<", $file) or return %hash;
while (my $line = <$fh>)
	{
	# A new section starts here
	if ( $line =~ /^\[/ )
		{
		($name) = split( /\:/, $line );
		chomp $name;
		$name=~s/\[//g;$name=~s/\]//g;
		$hash{$name} = "";
		}

	# Skip anything before the first section
	next unless ( defined $name );

	$hash{$name} .= $line;
	}
close($fh);

return(%hash);
}

sub save
{
my $smb = shift;
my @content = ();

if ( $smb eq 'shares')
	{while (my ($name, $option) = each %shares){chomp $option;$option =~ s/\r\n/\n/gi;$option =~ s/^\n//gi;$option =~ s/^\r//gi;$option =~ s/^.\n//gi;$option =~ s/^.\r//gi;push(@content, "$option\n");}	}

&General::write_file("${General::swroot}/samba/$smb", @content) or die "Can't $smb settings $!";

&General::system("/usr/local/bin/sambactrl", "smbsafeconf");
&General::system("/usr/local/bin/sambactrl", "smbreload");
}

sub writeconfiguration() {
	my @content = (<<END);
# global.settings by IPFire Project

[global]
server string = Samba on IPFire

workgroup = $sambasettings{'WORKGRP'}
realm = $mainsettings{'DOMAINNAME'}
passdb backend = smbpasswd

map to guest = $sambasettings{'MAPTOGUEST'}

guest account = $sambasettings{'GUESTACCOUNT'}
unix password sync = no

bind interfaces only = true
interfaces = green0 blue0 127.0.0.0/8
remote announce = $sambasettings{'REMOTEANNOUNCE'}
remote browse sync = $sambasettings{'REMOTESYNC'}

winbind separator = +
winbind uid = 10000-20000
winbind gid = 10000-20000
winbind use default domain = yes

# Log to syslog
logging = syslog

# Enable support for Apple
vfs objects = catia fruit streams_xattr recycle

# Enable following symlinks
wide links = yes

# Disable smb1 unix extensions
smb1 unix extensions = no

END

# Server Role
if ($sambasettings{'ROLE'} eq "standalone") {
	push(@content, "server role = standalone\n");
} elsif ($sambasettings{'ROLE'} eq "member") {
	push(@content, "server role = member server\n");
}

if ($sambasettings{'ENCRYPTION'} =~ m/(desired|required)/) {
	push(@content, "smb encrypt = $1\n");
}

# Include smb.conf.local
my $local = &General::read_file("${General::swroot}/samba/smb.conf.local");
push(@content, $local) if (defined $local);

&General::write_file("${General::swroot}/samba/global", @content) or die "Can't save the global settings: $!";
	&General::system("/usr/local/bin/sambactrl", "smbsafeconf");
}

sub joindomain {
	my $username = shift;
	my $password = shift;

	my @output = &General::system_output(
		"/usr/local/bin/sambactrl", "join", $username, $password,
	);

	# Join together the output
	return join("\n", @output);
}

# Parses the path and force user options from a share definition.
# Returns a hash with the keys path, force_user and error.
sub _parse_share_options {
	my ($shareoption) = @_;

	my $path;
	my $force_user;
	my $in_section = 0;

	foreach my $line (split(/\r?\n/, $shareoption)) {
		$in_section = 1 if ($line =~ /^\s*\[/);
		next unless ($in_section);

		# Ignore comments
		next if ($line =~ /^\s*[;#]/);

		# Do not try to guess paths that are spread over several lines
		if ($line =~ /\\\s*$/) {
			return { path => $path, force_user => $force_user,
				error => 'the share definition uses line continuation' };
		}

		if ($line =~ /^\s*(path|directory)\s*=\s*(.*?)\s*$/i) {
			my $value = $2;
			if (defined($path) && $path ne $value) {
				return { path => $path, force_user => $force_user,
					error => 'the share defines more than one path' };
			}
			$path = $value;
		} elsif ($line =~ /^\s*force\s+user\s*=\s*(.*?)\s*$/i) {
			my $value = $1;
			if (defined($force_user) && $force_user ne $value) {
				return { path => $path, force_user => $force_user,
					error => 'the share defines more than one force user' };
			}
			$force_user = $value;
		} elsif ($line =~ /^\s*(copy|include)\s*=/i) {
			return { path => $path, force_user => $force_user,
				error => 'the share uses copy or include' };
		}
	}

	return { path => $path, force_user => $force_user, error => '' };
}

# Normalises a share path and checks that it is below one of the directories
# that the sambactrl helper is allowed to manage. Returns undef if the path
# cannot be managed.
sub _normalise_share_path {
	my ($path) = @_;

	return undef unless (defined($path) && $path ne '');
	return undef if ($path =~ /[%\\"'#;\x00-\x1f\x7f]/);
	return undef unless ($path =~ m{\A/});

	$path =~ s{/+}{/}g;
	$path =~ s{/\z}{} if ($path ne '/');

	return undef if ($path eq '/' || length($path) >= 4096);

	foreach my $component (split(m{/}, $path)) {
		next if ($component eq '');
		return undef if ($component eq '.' || $component eq '..' || length($component) > 255);
	}

	foreach my $root ('/var/ipfire/samba', '/mnt') {
		return $path if ($path eq $root || index($path, "$root/") == 0);
	}

	return undef;
}

# Creates the directory configured in a share definition through the
# sambactrl helper. Returns a message for the UI, or an empty string.
sub ensure_share_directory {
	my ($shareoption) = @_;

	my $parsed = &_parse_share_options($shareoption);
	if ($parsed->{'error'}) {
		return _share_dir_error($parsed->{'path'}, $parsed->{'error'});
	}

	my $path = $parsed->{'path'};
	my $force_user = $parsed->{'force_user'};

	# Nothing to do if the share does not configure a path
	return '' unless (defined($path) && $path ne '');

	if ($path =~ /[%\\"'#;\x00-\x1f\x7f]/) {
		return _share_dir_error($path, 'the path contains characters that cannot be handled safely');
	}

	if ($path !~ m{\A/}) {
		return _share_dir_error($path, 'the path is not absolute');
	}

	# Normalise slashes so that the helper sees a canonical path
	$path =~ s{/+}{/}g;
	$path =~ s{/\z}{} if ($path ne '/');

	if ($path eq '/') {
		return _share_dir_error($path, 'refusing to use / as a share path');
	}
	if (length($path) >= 4096) {
		return _share_dir_error($path, 'the path is too long');
	}

	foreach my $component (split(m{/}, $path)) {
		next if ($component eq '');

		if ($component eq '.' || $component eq '..') {
			return _share_dir_error($path, 'the path contains . or .. components');
		}
	}

	# New directories are owned by the share's effective user
	my $owner;
	if (defined($force_user) && $force_user ne '') {
		if ($force_user !~ /\A[A-Za-z0-9_-]+\z/ || $force_user =~ /\A-/) {
			return _share_dir_error($path, "unsupported force user '$force_user'");
		}
		$owner = $force_user;
	}

	my @command = ("/usr/local/bin/sambactrl", "smbsharemkdir", $path);
	push(@command, $owner) if (defined($owner));

	my @output = &General::system_output({ stderr => 1 }, @command);
	my $status = $? >> 8;

	my $result = join(" ", map { chomp; $_ } @output);
	$result =~ s/\s+/ /g;
	$result =~ s/^\s+|\s+$//g;

	if ($status != 0) {
		$result = "unknown error" if ($result eq '');
		return "Share saved, but directory '$path' was not created: $result.";
	}

	if ($result eq 'created') {
		if (defined($owner)) {
			return "Share saved. Created directory '$path' (owner: $owner).";
		}
		return "Share saved. Created directory '$path' (owned by root; set 'force user' or adjust ownership).";
	}

	return '';
}

sub _share_dir_error {
	my ($path, $reason) = @_;

	my $shown = defined($path) ? $path : '';
	$shown =~ s/[\x00-\x1f\x7f]/ /g;

	if ($shown eq '') {
		return "Share saved, but the directory was not created automatically: $reason.";
	}
	return "Share saved, but directory '$shown' was not created automatically: $reason.";
}
