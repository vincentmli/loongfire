#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2016  IPFire Team  <info@ipfire.org>                          #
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
use Guardian::Socket;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my $string=();
my $memory=();
my @memory=();
my @pid=();
my @guardian=();

# Path to the guardian.ignore file.
my $ignorefile ='/var/ipfire/guardian/guardian.ignore';

# Hash which contains the supported modules and the
# file locations on IPFire systems.
my %module_file_locations = (
	"HTTPD" => "/var/log/httpd/error_log",
	"SSH" => "/var/log/messages",
);

our %netsettings = ();
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

our %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

# File declarations.
my $settingsfile = "${General::swroot}/guardian/settings";
my $ignoredfile = "${General::swroot}/guardian/ignored";

# Create empty settings and ignoredfile if they do not exist yet.
unless (-e "$settingsfile") { &General::touch($settingsfile); }
unless (-e "$ignoredfile") { &General::touch($ignoredfile); }

our %settings = ();
our %ignored  = ();

$settings{'ACTION'} = '';

$settings{'GUARDIAN_ENABLED'} = 'off';
$settings{'GUARDIAN_MONITOR_SSH'} = 'on';
$settings{'GUARDIAN_MONITOR_HTTPD'} = 'on';
$settings{'GUARDIAN_MONITOR_OWNCLOUD'} = '';
$settings{'GUARDIAN_LOG_FACILITY'} = 'syslog';
$settings{'GUARDIAN_LOGLEVEL'} = 'info';
$settings{'GUARDIAN_BLOCKCOUNT'} = '3';
$settings{'GUARDIAN_BLOCKTIME'} = '86400';
$settings{'GUARDIAN_FIREWALL_ACTION'} = 'DROP';
$settings{'GUARDIAN_LOGFILE'} = '/var/log/guardian/guardian.log';

my $errormessage = '';

&Header::showhttpheaders();

# Get GUI values.
&Header::getcgihash(\%settings);

# Going back from the editor shows the main page without selecting an entry
if ($settings{'ACTION'} eq _('Back')) {
	$settings{'ID'} = '';
	$settings{'ACTION'} = '';
}

# Check if a given ID is numeric and refers to an existing entry.
if ($settings{'ID'} ne '') {
	my %ignored = ();

	# Read-in ignoredfile.
	&General::readhasharray($ignoredfile, \%ignored);

	unless (&General::is_number($settings{'ID'}) && (exists($ignored{$settings{'ID'}}))) {
		$errormessage = _('Invalid Input');

		# Don't perform any action.
		undef($settings{'ID'});
		$settings{'ACTION'} = '';
	}
}

# The rules to check the settings (the last error is shown)
my $settings_rules = [
	"GUARDIAN_BLOCKTIME" => { type => "number", min => 1, required => 1,
		message => _('Invalid BlockTime: Please provide a natural number higher than zero.') },
	"GUARDIAN_BLOCKCOUNT" => { type => "number", min => 1, required => 1,
		message => _('Invalid BlockCount: Please provide a natural number higher than zero.') },

	# Only files in /var/log without ".."
	"GUARDIAN_LOGFILE" => { type => "pattern", pattern => qr/\/var\/log\/(?!.*\.\.)[a-zA-Z0-9\.\/]+/, required => 1,
		message => _('The provided path for the log file is not valid.') },

	(map { $_ => { type => "one_of", choices => [ "on", "off" ], message => _('Invalid Input') } }
		("GUARDIAN_ENABLED", "GUARDIAN_MONITOR_SSH", "GUARDIAN_MONITOR_HTTPD", "GUARDIAN_MONITOR_OWNCLOUD")),

	"GUARDIAN_LOG_FACILITY" => { type => "one_of", choices => [ "syslog", "file", "console" ], required => 1,
		message => _('Invalid Input') },
	"GUARDIAN_LOGLEVEL" => { type => "one_of", choices => [ "off", "info", "debug" ], required => 1,
		message => _('Invalid Input') },
	"GUARDIAN_FIREWALL_ACTION" => { type => "one_of", choices => [ "DROP", "REJECT" ], required => 1,
		message => _('Invalid Input') },
];

# The rules to check an ignored host (the last error is shown)
my $ignore_rules = [
	"IGNORE_ENTRY_ADDRESS" => { type => "ip_address_or_subnet", required => 1,
		empty_message => _('Empty input: Please enter a valid host address or subnet.'),
		message => _('Invalid host address or subnet.') },

	# The remark must not contain any commas, which would break the file format
	"IGNORE_ENTRY_REMARK" => { type => "pattern", pattern => qr/[^,\r\n]*/,
		message => _('Invalid characters in remark.') },
];

## Perform input checks and save settings.
#
if ($settings{'ACTION'} eq _('Save')) {
	my @errors = &UI::Validate::check(\%settings, $settings_rules);

	# Show the last error
	$errormessage = $errors[-1] if (@errors);

	# Only continue if no error message has been set.
	if($errormessage eq '') {
		# Write configuration settings to file.
		&General::writehash("${General::swroot}/guardian/settings", \%settings);

		# Update configuration files.
		&BuildConfiguration();
	}

## Add/edit an entry to the ignore file.
#
} elsif (($settings{'ACTION'} eq _('Add')) || ($settings{'ACTION'} eq _('Update'))) {

	my @errors = &UI::Validate::check(\%settings, $ignore_rules);

	# Show the last error
	$errormessage = $errors[-1] if (@errors);

	# Go further if there was no error.
	if ($errormessage eq '') {
		my %ignored = ();
		my $id;
		my $status;

		# Assign hash values.
		my $new_entry_address = $settings{'IGNORE_ENTRY_ADDRESS'};
		my $new_entry_remark = $settings{'IGNORE_ENTRY_REMARK'};

		# Read-in ignoredfile.
		&General::readhasharray($ignoredfile, \%ignored);

		# Check if we should edit an existing entry and got an ID.
		if (($settings{'ACTION'} eq _('Update')) && ($settings{'ID'})) {
			# Assin the provided id.
			$id = $settings{'ID'};

			# Undef the given ID.
			undef($settings{'ID'});

			# Grab the configured status of the corresponding entry.
			$status = $ignored{$id}[2];
		} else {
			# Each newly added entry automatically should be enabled.
			$status = "enabled";

			# Generate the ID for the new entry.
			#
			# Sort the keys by their ID and store them in an array.
			my @keys = sort { $a <=> $b } keys %ignored;

			# Reverse the key array.
			my @reversed = reverse(@keys);

			# Obtain the last used id.
			my $last_id = @reversed[0];

			# Increase the last id by one and use it as id for the new entry.
			$id = ++$last_id;
		}

		# Add/Modify the entry to/in the ignored hash.
		$ignored{$id} = ["$new_entry_address", "$new_entry_remark", "$status"];

		# Write the changed ignored hash to the ignored file.
		&General::writehasharray($ignoredfile, \%ignored);

		# Regenerate the ignore file.
		&GenerateIgnoreFile();
	}

	# Send reload command through socket connection.
	&Guardian::Socket::Client("reload-ignore-list");

## Toggle Enabled/Disabled for an existing entry on the ignore list.
#

} elsif ($settings{'ACTION'} eq _('Enable or Disable')) {
	my %ignored = ();

	# Only go further, if an ID has been passed.
	if ($settings{'ID'}) {
		# Assign the given ID.
		my $id = $settings{'ID'};

		# Undef the given ID.
		undef($settings{'ID'});

		# Read-in ignoredfile.
		&General::readhasharray($ignoredfile, \%ignored);

		# Grab the configured status of the corresponding entry.
		my $status = $ignored{$id}[2];

		# Switch the status.
		if ($status eq "disabled") {
			$status = "enabled";
		} else {
			$status = "disabled";
		}

		# Modify the status of the existing entry.
		$ignored{$id} = ["$ignored{$id}[0]", "$ignored{$id}[1]", "$status"];

		# Write the changed ignored hash to the ignored file.
		&General::writehasharray($ignoredfile, \%ignored);

		# Regenerate the ignore file.
		&GenerateIgnoreFile();

		# Send reload command through socket connection.
		&Guardian::Socket::Client("reload-ignore-list");
	}

## Remove entry from ignore list.
#
} elsif ($settings{'ACTION'} eq _('Remove')) {
	my %ignored = ();

	# Read-in ignoredfile.
	&General::readhasharray($ignoredfile, \%ignored);

	# Drop entry from the hash.
	delete($ignored{$settings{'ID'}});

	# Undef the given ID.
	undef($settings{'ID'});

	# Write the changed ignored hash to the ignored file.
	&General::writehasharray($ignoredfile, \%ignored);

	# Regenerate the ignore file.
	&GenerateIgnoreFile();

	# Send reload command through socket connection.
	&Guardian::Socket::Client("reload-ignore-list");

## Block a user given address or subnet.
#
} elsif ($settings{'ACTION'} eq _('Block')) {

	# Assign some temporary variables used for input validation.
	my $input = $settings{'ADDRESS_BLOCK'};
	my $green = $netsettings{'GREEN_ADDRESS'};
	my $blue = $netsettings{'BLUE_ADDRESS'};
	my $orange = $netsettings{'ORANGE_ADDRESS'};
	my $red = $netsettings{'RED_ADDRESS'};

	# File declarations.
	my $gatewayfile = "${General::swroot}/red/remote-ipaddress";

	# Get gateway address.
	my $gateway = &Network::grab_address_from_file($gatewayfile);

	# Check if any input has been performed.
	if ($input eq '') {
		$errormessage = _('Empty input: Please enter a valid host address or subnet.');
	}

	# Check if the given input is localhost (127.0.0.1).
	elsif ($input eq "127.0.0.1") {
		$errormessage = _('Blocking of the given address is not allowed.');
	}

	# Check if the given input is anywhere (0.0.0.0).
	elsif ($input eq "0.0.0.0") {
		$errormessage = _('Blocking of the given address is not allowed.');
	}

	# Check if the given input is one of the interface addresses or our gateway.
	elsif ($input eq "$green" || $input eq "$blue" || $input eq "$orange" || $input eq "$red" || $input eq "$gateway") {
		$errormessage = _('Blocking of the given address is not allowed.');
	}

	# Check if the given input is a valid IP address.
        elsif (!&Network::check_ip_address($input)) {
                        $errormessage = _('Invalid host address or subnet.');
	}

	&UI::Validate::mark("ADDRESS_BLOCK") if ($errormessage ne '');

        # Go further if there was no error.
        if ($errormessage eq '') {
                my $block = $settings{'ADDRESS_BLOCK'};

		# Send command to block the specified address through socket connection.
		&Guardian::Socket::Client("block $block");
        }

## Unblock address or subnet.
#
} elsif ($settings{'ACTION'} eq _('Unblock')) {

	if (my ($error) = &UI::Validate::check(\%settings, [
		"ADDRESS_UNBLOCK" => { type => "ip_address_or_subnet", required => 1,
			empty_message => _('Empty input: Please enter a valid host address or subnet.'),
			message => _('Invalid host address or subnet.') },
	])) {
		$errormessage = $error;
	}

	# Go further if there was no error.
	if ($errormessage eq '') {
                my $unblock = $settings{'ADDRESS_UNBLOCK'};

		# Send command to unblock the given address through socket connection.
		&Guardian::Socket::Client("unblock $unblock");
	}

## Unblock all.
#
} elsif ($settings{'ACTION'} eq _('Unblock All')) {

	# Send flush command through socket connection.
	&Guardian::Socket::Client("flush");
}

# Remember what has been submitted to show it again after an error
my %submitted = %settings;

# Load settings from files.
&General::readhash("${General::swroot}/guardian/settings", \%settings);
&General::readhasharray("${General::swroot}/guardian/ignored", \%ignored);

# Call functions to generate whole page.
&showMainBox();
&showIgnoreBox();
&showBlockedBox();

# Function to display the status of guardian and allow base configuration.
sub showMainBox() {
	&Header::openpage(_('Guardian Configuration'), 1, '');

	# Print errormessage if there is one.
	&Header::errorbox($errormessage);

	&Header::opensection();

	&Header::ServiceStatus({
		_('Guardian Service') => {
			"process" => "guardian",
		}
	});

	&Header::closesection();

	# Draw elements for guardian configuration.
	&Header::openbox('100%', 'center', _('Guardian Configuration'));

	# After an error in this form show what has been submitted
	my $values = (($submitted{'ACTION'} eq _('Save')) && $errormessage) ? \%submitted : \%settings;

	my $form = UI::Form->new(values => $values, title => _('Common Settings'),
		rules => $settings_rules);

	$form->checkbox("GUARDIAN_ENABLED", _('Enable Guardian:'));

	$form->radio("GUARDIAN_MONITOR_SSH", _('SSH Brute Force Detection'), inline => 1,
		options => [ [ "on", "on" ], [ "off", "off" ] ]);
	$form->radio("GUARDIAN_MONITOR_HTTPD", _('httpd Brute Force Detection'), inline => 1,
		options => [ [ "on", "on" ], [ "off", "off" ] ]);

	# The options are shown and hidden by the script above
	$form->select("GUARDIAN_LOG_FACILITY", _('Log Facility:'), id => "GUARDIAN_LOG_FACILITY", options => [
		[ "syslog",  _('System Log'), id => "logfacility_syslog" ],
		[ "file",    _('File') ],
		[ "console", _('Console') ],
	]);
	$form->select("GUARDIAN_LOGLEVEL", _('Log Level:'), id => "GUARDIAN_LOGLEVEL", options => [
		[ "off",   _('Off') ],
		[ "info",  _('Info') ],
		[ "debug", _('Debug'), id => "loglevel_debug" ],
	]);
	# The field is hidden unless the log is written to a file
	$form->text("GUARDIAN_LOGFILE", _('Log File:'), row_class => "GUARDIAN_LOGFILE", required => 0);

	$form->select("GUARDIAN_FIREWALL_ACTION", _('Firewall Action:'), options => [
		[ "DROP",   "Drop" ],
		[ "REJECT", "Reject" ],
	]);
	$form->number("GUARDIAN_BLOCKCOUNT", _('Strike Threshold:'));
	$form->number("GUARDIAN_BLOCKTIME", _('Block Time (seconds):'));

	$form->submit(_('Save'));

	print $form->render();

	&Header::closebox();
}

# Function to show elements of the guardian ignorefile and allow to add or remove single members of it.
sub showIgnoreBox() {
        &Header::openbox('100%', 'center', _('Ignored Hosts'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('IP Address') },
			{ title => _('Remark') },
		],
		empty => _('No entries at the moment.'),
	);

	# Loop through all entries of the hash.
	foreach my $key (sort { $a <=> $b } keys %ignored) {
		# Assign data array positions to some nice variable names.
		my $address = $ignored{$key}[0];
		my $remark = $ignored{$key}[1];
		my $status  = $ignored{$key}[2];

		$table->add_row([ $address, $remark ],
			actions => [
				{ action => _('Enable or Disable'), image => ($status eq 'enabled') ? "on" : "off", hidden => { ID => $key } },
				{ action => _('Edit'), image => "edit", hidden => { ID => $key } },
				{ action => _('Remove'), image => "remove", hidden => { ID => $key } },
			],
			highlight => ($settings{'ID'} eq $key),
		);
	}

	print $table->render();

	# Section to add new elements or edit existing ones.
	my $buttontext;
	my $title;
	my $entry_address;
	my $entry_remark;

	# Check if an ID (key) has been given, in this case an existing entry should be edited.
	if ($settings{'ID'} ne '') {
		$buttontext = _('Update');
		$title = _('Update');

		# Grab address and remark for the given key.
		$entry_address = $ignored{$settings{'ID'}}[0];
		$entry_remark = $ignored{$settings{'ID'}}[1];
	} else {
		$buttontext = _('Add');
		$title = _('Add a New Entry');
	}

	# After an error show what has been submitted
	if ($errormessage && (($submitted{'ACTION'} eq _('Add')) || ($submitted{'ACTION'} eq _('Update')))) {
		$entry_address = $submitted{'IGNORE_ENTRY_ADDRESS'};
		$entry_remark  = $submitted{'IGNORE_ENTRY_REMARK'};
	}

	my $form = UI::Form->new(title => $title, hidden => { ID => $settings{'ID'} // '' },
		rules => $ignore_rules);

	$form->text("IGNORE_ENTRY_ADDRESS", _('IP Address:'), value => $entry_address // "", required => 1);
	$form->text("IGNORE_ENTRY_REMARK", _('Remark:'), value => $entry_remark // "");

	$form->submit($buttontext);

	# Leave the editor without saving
	$form->submit(_('Back'), formnovalidate => 1) if ($settings{'ID'} ne '');

	print $form->render();

	&Header::closebox();
}

# Function to list currently blocked addresses from guardian and unblock them or add custom entries to block.
sub showBlockedBox() {
	&Header::openbox('100%', 'center', _('Currently Blocked Hosts'));

	my $table = UI::Table->new(
		columns => [
			{ title => _('Currently Blocked Hosts'), html => 1 },
		],
		empty  => _('No entries at the moment.'),
		legend => 0,
	);

	# Launch function to get the currently blocked hosts.
	my @blocked_hosts = &GetBlockedHosts();

	# Loop through our blocked hosts array.
	foreach my $blocked_host (@blocked_hosts) {
		$table->add_row([
				"<a href='/cgi-bin/ipinfo.cgi?ip=@{[ &Header::escape(URI::Escape::uri_escape($blocked_host)) ]}'>@{[ &Header::escape($blocked_host) ]}</a>",
			],
			actions => [
				{ action => _('Unblock'), image => "remove", title => _('Unblock'), hidden => { ADDRESS_UNBLOCK => $blocked_host } },
			],
		);
	}

	print $table->render();

	# Section for a manual block of an IP-address.
	my $form = UI::Form->new();

	# After an error show what has been submitted
	$form->text("ADDRESS_BLOCK", _('Block Host:'),
		value => ($errormessage && ($submitted{'ACTION'} eq _('Block'))) ? $submitted{'ADDRESS_BLOCK'} : "");

	$form->submit(_('Block'));
	$form->submit(_('Unblock All'));

	print $form->render();

	&Header::closebox();
}

&Header::closepage();

sub GetBlockedHosts() {
	# Create new, empty array.
	my @hosts;

	# Launch helper to get chains from iptables.
	my @output = &General::system_output({ stderr => 0 }, "/usr/local/bin/getipstat");

	# Loop through the entire output.
	foreach (@output) {
		my $line = $_;

		# Search for the guardian chain and extract
		# the lines between it and the next empty line
		# which is placed before the next firewall
		# chain starts.
		if ($line =~ /^Chain GUARDIAN/ .. /^\s*$/) {
			# Skip descriptive lines.
			next if ($line =~ /^Chain/);
			next if ($line =~ /^ pkts/);

			# Generate array, based on the line content (separator is a single or multiple space)
			my @comps = split(/\s{1,}/, $line);
			my ($lead, $pkts, $bytes, $target, $prot, $opt, $in, $out, $source, $destination) = @comps;

			# Assign different variable names.
			my $blocked_host = $source;

			# Add host to our hosts array.
			if ($blocked_host) {
				push(@hosts, $blocked_host);
			}
		}
	}

	# Return our sorted list.
	return sort { &Network::compare_ip_addresses($a, $b) } @hosts;
}

sub BuildConfiguration() {
	my %settings = ();
	&General::readhash("${General::swroot}/guardian/settings", \%settings);

	my $configfile = "${General::swroot}/guardian/guardian.conf";

	# Create the configfile if none exists yet.
	unless (-e "$configfile") { &General::touch($configfile); }

	my @content = ();

	# Config file header.
	push(@content, "# Autogenerated configuration file.\n");
	push(@content, "# All user modifications will be overwritten.\n\n");

	# Settings for the logging mechanism.
	push(@content, "# Log settings.\n");
	push(@content, "LogFacility = $settings{'GUARDIAN_LOG_FACILITY'}\n");

	if ($settings{'GUARDIAN_LOG_FACILITY'} eq "file") {
		push(@content, "LogFile = $settings{'GUARDIAN_LOGFILE'}\n");
	}

	push(@content, "LogLevel = $settings{'GUARDIAN_LOGLEVEL'}\n\n");

	# IPFire related static settings.
	push(@content, "# IPFire related settings.\n");
	push(@content, "FirewallEngine = IPtables\n");
	push(@content, "SocketOwner = nobody:nobody\n");
	push(@content, "IgnoreFile = $ignorefile\n\n");

	# Configured block values.
	push(@content, "# Configured block settings.\n");
	push(@content, "BlockCount = $settings{'GUARDIAN_BLOCKCOUNT'}\n");
	push(@content, "BlockTime = $settings{'GUARDIAN_BLOCKTIME'}\n");
	push(@content, "FirewallAction = $settings{'GUARDIAN_FIREWALL_ACTION'}\n\n");

	# Enabled modules.
	# Loop through whole settings hash.
	push(@content, "# Enabled modules.\n");
	foreach my $option (keys %settings) {
		# Search for enabled modules.
		if ($option =~ /GUARDIAN_MONITOR_(.*)/) {
			# Skip if module is not enabled.
			next unless($settings{$option} eq "on");

			# Skip module if no file location is available.
			next unless(exists($module_file_locations{$1}));

			# Add enabled module and defined path to the config file.
			push(@content, "Monitor_$1 = $module_file_locations{$1}\n");
		}
	}

	# Module settings.
	push(@content, "\n# Module settings.\n");

	# Write configfile.
	&General::write_file($configfile, @content);

	# Generate ignore file.
	&GenerateIgnoreFile();

	# Check if guardian should be started or stopped.
	if($settings{'GUARDIAN_ENABLED'} eq 'on') {
		&General::system("/usr/local/bin/addonctrl", "guardian", "restart");
	} else {
		# Stop the daemon.
		&General::system("/usr/local/bin/addonctrl", "guardian", "stop");
	}
}

sub GenerateIgnoreFile() {
	my %ignored = ();

	# Read-in ignoredfile.
	&General::readhasharray($ignoredfile, \%ignored);

	# Create the guardian.ignore file if not exist yet.
	unless (-e "$ignorefile") { &General::touch($ignorefile); }

	my @content = ();

	# Config file header.
	push(@content, "# Autogenerated configuration file.\n");
	push(@content, "# All user modifications will be overwritten.\n\n");

	# Add IFPire interfaces and gateway to the ignore file.
	#
	# Assign some temporary variables for the IPFire interfaces.
	my $green = $netsettings{'GREEN_ADDRESS'};
	my $blue = $netsettings{'BLUE_ADDRESS'};
	my $orange = $netsettings{'ORANGE_ADDRESS'};

	# File declarations.
	my $public_address_file = "${General::swroot}/red/local-ipaddress";
	my $gatewayfile = "${General::swroot}/red/remote-ipaddress";

	# Write the obtained addresses to the ignore file.
	push(@content, "# IPFire local interfaces.\n");
	push(@content, "$green\n");

	# Check if a blue interface exists.
	if ($blue) {
		# Add blue address.
		push(@content, "$blue\n");
	}

	# Check if an orange interface exists.
	if ($orange) {
		# Add orange address.
		push(@content, "$orange\n");
	}

	push(@content, "\n# IPFire red interface, gateway and used DNS-servers.\n");
	push(@content, "# Include the corresponding files to obtain the addresses.\n");
	push(@content, "Include_File = $public_address_file\n");
	push(@content, "Include_File = $gatewayfile\n");

	# Add all user defined hosts and networks to the ignore file.
	#
	# Check if the hash contains any elements.
	if (keys (%ignored)) {
		# Write headline.
		push(@content, "\n# User defined hosts/networks.\n");

		# Loop through the entire hash and write the host/network
		# and remark to the ignore file.
		while ( (my $key) = each %ignored) {
			my $address = $ignored{$key}[0];
			my $remark = $ignored{$key}[1];
			my $status = $ignored{$key}[2];

			# Check if the status of the entry is "enabled".
			if ($status eq "enabled") {
				# Check if the address/network is valid.
				if (&Network::check_ip_address_or_subnet($address)) {
					# Write the remark to the file.
					push(@content, "# $remark\n");

					# Write the address/network to the ignore file.
					push(@content, "$address\n\n");
				}
			}
                }
	}

	# Write ignorefile.
	&General::write_file($ignorefile, @content);
}
