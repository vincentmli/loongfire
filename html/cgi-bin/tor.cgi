#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2023  IPFire Team  <info@ipfire.org>                     #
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
use IO::Socket;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/location-functions.pl";
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

use UI::Form;
use UI::Table;
use UI::Validate;

my @bandwidth_limits = (
	1000 * 1024, # 1 GBit/s
	 500 * 1024,
	 200 * 1024,
	 100 * 1024, # 100 MBit/s
	  64 * 1024,
	  50 * 1024,
	  25 * 1024,
	  20 * 1024,
	  16 * 1024,
	  10 * 1024,
	   8 * 1024,
	   4 * 1024,
	   2 * 1024,
	       1024  # 1 MBit/s
);
my @accounting_periods = ('daily', 'weekly', 'monthly');
my %accounting_period_names = (
	'daily'   => _('Daily'),
	'weekly'  => _('Weekly'),
	'monthly' => _('Monthly'),
);

my $TOR_CONTROL_PORT = 9051;

our %netsettings = ();
&General::readhash("${General::swroot}/ethernet/settings", \%netsettings);

our %mainsettings = ();
&General::readhash("${General::swroot}/main/settings", \%mainsettings);

our %settings = ();

$settings{'TOR_ENABLED'} = 'off';
$settings{'TOR_SOCKS_PORT'} = 9050;
$settings{'TOR_EXIT_COUNTRY'} = '';
$settings{'TOR_USE_EXIT_NODES'} = '';
$settings{'TOR_GUARD_COUNTRY'} = '';
$settings{'TOR_USE_GUARD_NODES'} = '';
$settings{'TOR_ALLOWED_SUBNETS'} = "$netsettings{'GREEN_NETADDRESS'}\/$netsettings{'GREEN_NETMASK'}";
if (&Network::is_zone_available("blue")) {
	$settings{'TOR_ALLOWED_SUBNETS'} .= ",$netsettings{'BLUE_NETADDRESS'}\/$netsettings{'BLUE_NETMASK'}";
}

$settings{'TOR_RELAY_ENABLED'} = 'off';
$settings{'TOR_RELAY_MODE'} = 'relay';
$settings{'TOR_RELAY_ADDRESS'} = '';
$settings{'TOR_RELAY_PORT'} = 9001;
$settings{'TOR_RELAY_DIRPORT'} = 0;
$settings{'TOR_RELAY_NICKNAME'} = '';
$settings{'TOR_RELAY_CONTACT_INFO'} = '';
$settings{'TOR_RELAY_BANDWIDTH_RATE'} = 0;
$settings{'TOR_RELAY_BANDWIDTH_BURST'} = 0;
$settings{'TOR_RELAY_ACCOUNTING_LIMIT'} = 0;
$settings{'TOR_RELAY_ACCOUNTING_PERIOD'} = 'daily';

$settings{'ACTION'} = '';

my $errormessage = '';
my $warnmessage = '';

&Header::showhttpheaders();

# Get GUI values.
&Header::getcgihash(\%settings);

# The rules to check the settings (the last error is shown)
my $settings_rules = [
	"TOR_RELAY_NICKNAME" => { type => "pattern", pattern => qr/[a-zA-Z0-9]+/,
		message => "@{[ _('Invalid Relay Nickname:') ]} %s" },
	"TOR_SOCKS_PORT" => { type => "port", required => 1,
		message => "@{[ _('Invalid SOCKS Port:') ]} %s" },
	"TOR_RELAY_PORT" => { type => "port", required => 1,
		message => "@{[ _('Invalid Relay Port:') ]} %s" },

	# Check the values of the checkboxes and drop-downs
	(map { $_ => { type => "one_of", choices => [ "on", "off" ], required => 1, message => _('Invalid Input') } }
		("TOR_ENABLED", "TOR_RELAY_ENABLED")),
	"TOR_RELAY_MODE" => { type => "one_of", choices => [ "exit", "relay", "bridge", "private-bridge" ],
		required => 1, message => _('Invalid Input') },
	(map { $_ => { type => "one_of", choices => [ 0, @bandwidth_limits ], required => 1, message => _('Invalid Input') } }
		("TOR_RELAY_BANDWIDTH_RATE", "TOR_RELAY_BANDWIDTH_BURST")),
	"TOR_RELAY_ACCOUNTING_PERIOD" => { type => "one_of", choices => \@accounting_periods,
		required => 1, message => _('Invalid Input') },

	# The contact info is written into torrc
	"TOR_RELAY_CONTACT_INFO" => { type => "pattern", pattern => qr/[^\r\n]*/, message => _('Invalid Input') },

	"TOR_RELAY_ACCOUNTING_LIMIT" => { type => "number", min => 0, required => 1,
		message => "@{[ _('Invalid Accounting Limit:') ]} %s" },

	# 0 disables the directory port
	"TOR_RELAY_DIRPORT" => { type => "port", required => 1, when => sub { $_[0]->{'TOR_RELAY_DIRPORT'} ne '0' },
		message => "@{[ _('Invalid Directory Port:') ]} %s" },
	"TOR_RELAY_ADDRESS" => { type => "ip_address_or_fqdn",
		message => "@{[ _('Invalid Relay Address:') ]} %s" },
];

# Create tor command connection.
our $torctrl = &TorConnect();

# Toggle enable/disable field.
if ($settings{'ACTION'} eq _('Save')) {
	my @errors = &UI::Validate::check(\%settings, $settings_rules);

	# Show the last error
	$errormessage = $errors[-1] if (@errors);

	# Check the selected countries against the list of known countries
	my @country_codes = &Location::Functions::get_locations("no_special_locations");

	foreach my $key ("TOR_GUARD_COUNTRY", "TOR_EXIT_COUNTRY") {
		foreach my $country (split(/\|/, $settings{$key})) {
			next if ($country eq '');

			unless (grep { uc($_) eq $country } @country_codes) {
				$errormessage = "@{[ _('Invalid Input') ]}: @{[ &Header::escape($country) ]}";
				&UI::Validate::mark($key);
			}
		}
	}

	my @temp = split(/[\n,]/,$settings{'TOR_ALLOWED_SUBNETS'});
	$settings{'TOR_ALLOWED_SUBNETS'} = "";
	foreach (@temp) {
		s/^\s+//g; s/\s+$//g;
		if ($_) {
			unless (&Network::check_subnet($_)) {
				$errormessage = "@{[ _('Invalid IP Subnet:') ]} @{[ &Header::escape($_) ]}";
				&UI::Validate::mark("TOR_ALLOWED_SUBNETS");
			}
			$settings{'TOR_ALLOWED_SUBNETS'} .= $_.",";
		}
	}

	@temp = split(/[\n,]/,$settings{'TOR_USE_EXIT_NODES'});
	$settings{'TOR_USE_EXIT_NODES'} = "";
	foreach (@temp) {
		s/^\s+//g; s/\s+$//g;
		if ($_) {
			# Only allow fingerprints and nicknames
			unless (/^\$?[A-Za-z0-9]{1,40}\z/) {
				$errormessage = "@{[ _('Invalid Input') ]}: @{[ &Header::escape($_) ]}";
				&UI::Validate::mark("TOR_USE_EXIT_NODES");
			}
			$settings{'TOR_USE_EXIT_NODES'} .= $_.",";
		}
	}

	@temp = split(/[\n,]/,$settings{'TOR_USE_GUARD_NODES'});
	$settings{'TOR_USE_GUARD_NODES'} = "";
	foreach (@temp) {
		s/^\s+//g; s/\s+$//g;
		if ($_) {
			# Only allow fingerprints and nicknames
			unless (/^\$?[A-Za-z0-9]{1,40}\z/) {
				$errormessage = "@{[ _('Invalid Input') ]}: @{[ &Header::escape($_) ]}";
				&UI::Validate::mark("TOR_USE_GUARD_NODES");
			}
			$settings{'TOR_USE_GUARD_NODES'} .= $_.",";
		}
	}

	if ($errormessage eq '') {
		# Burst bandwidth must be less or equal to bandwidth rate.
		if ($settings{'TOR_RELAY_BANDWIDTH_RATE'} == 0) {
			$settings{'TOR_RELAY_BANDWIDTH_BURST'} = 0;

		} elsif ($settings{'TOR_RELAY_BANDWIDTH_BURST'} < $settings{'TOR_RELAY_BANDWIDTH_RATE'}) {
			$settings{'TOR_RELAY_BANDWIDTH_BURST'} = $settings{'TOR_RELAY_BANDWIDTH_RATE'};
		}

		# Write configuration settings to file.
		&General::writehash("${General::swroot}/tor/settings", \%settings);

		# Update configuration files.
		&BuildConfiguration();
	}
} else {
	# Load settings from file.
	&General::readhash("${General::swroot}/tor/settings", \%settings);
}

&showMainBox();

# Close Tor control connection.
&TorClose($torctrl);

# Functions

sub showMainBox() {
	&Header::openpage(_('Tor Configuration'), 1, '');

	&Header::errorbox($errormessage);

	my @temp = split(",", $settings{'TOR_ALLOWED_SUBNETS'});
	$settings{'TOR_ALLOWED_SUBNETS'} = join("\n", @temp);

	@temp = split(",", $settings{'TOR_USE_EXIT_NODES'});
	$settings{'TOR_USE_EXIT_NODES'} = join("\n", @temp);

	@temp = split(",", $settings{'TOR_USE_GUARD_NODES'});
	$settings{'TOR_USE_GUARD_NODES'} = join("\n", @temp);

	# The form spans the boxes with the configuration
	my $form = UI::Form->new(values => \%settings, title => _('Common Settings'),
		rules => $settings_rules);

	print $form->start();

	&Header::openbox('100%', 'center', _('Tor'));

	&Header::ServiceStatus({
		_('Tor Service') => {
			"process" => "tor",
		}
	});

	&Header::closebox();

	&Header::openbox('100%', 'center', _('Tor Configuration'));

	$form->checkbox("TOR_ENABLED", _('Enable Tor:'));
	$form->text("TOR_SOCKS_PORT", _('SOCKS Port:'), mark_required => 1);
	$form->checkbox("TOR_RELAY_ENABLED", _('Enable Tor Relay:'));

	$form->section(_('Access Control'));

	$form->textarea("TOR_ALLOWED_SUBNETS", _('Allowed Subnets (one per line):'), cols => 32, rows => 3, wrap => "off");

	# All countries to select guard and exit nodes
	my @countries = ([ "", "- " . _('Any Country') . " -" ]);

	foreach my $country_code (&Location::Functions::get_locations("no_special_locations")) {
		# Convert country code into upper case format.
		$country_code = uc($country_code);

		# Get country name.
		my $country_name = &Location::Functions::get_full_country_name($country_code);

		push(@countries, [ $country_code, "$country_name ($country_code)" ]);
	}

	$form->section(_('Guard Nodes'));

	$form->select("TOR_GUARD_COUNTRY", "", multiple => 1, options => \@countries,
		selected => [ grep { $_ ne '' } split(/\|/, $settings{'TOR_GUARD_COUNTRY'}) ]);
	$form->textarea("TOR_USE_GUARD_NODES", _('Use only these guard nodes (one fingerprint per line):'), cols => 32, rows => 3, wrap => "off");

	$form->section(_('Exit Nodes'));

	$form->select("TOR_EXIT_COUNTRY", "", multiple => 1, options => \@countries,
		selected => [ grep { $_ ne '' } split(/\|/, $settings{'TOR_EXIT_COUNTRY'}) ]);
	$form->textarea("TOR_USE_EXIT_NODES", _('Use only these exit nodes (one fingerprint per line):'), cols => 32, rows => 3, wrap => "off");

	print $form->fields();

	&Header::closebox();

	# Tor relay box
	&Header::openbox('100%', 'center', _('Tor Relay Configuration'));

	$form->select("TOR_RELAY_MODE", _('Relay Mode:'), options => [
		[ "exit",           _('Exit-Node') ],
		[ "relay",          _('Relay Only') ],
		[ "bridge",         _('Bridge') ],
		[ "private-bridge", _('Private Bridge') ],
	]);
	$form->text("TOR_RELAY_NICKNAME", _('Relay Nickname:'), maxlength => 19);
	$form->text("TOR_RELAY_ADDRESS", _('Relay Address:'));
	$form->text("TOR_RELAY_PORT", _('Relay Port:'), mark_required => 1);
	$form->text("TOR_RELAY_DIRPORT", _('Directory Port:'), required => 1, mark_required => 1,
		help => _('0 = Disabled'));
	$form->text("TOR_RELAY_CONTACT_INFO", _('Contact Info:'));

	$form->section(_('Bandwidth Settings'));

	my @bandwidths = map { [ $_, ($_ >= 1024) ? ($_ / 1024) . " Mbit/s" : "$_ kbit/s" ] } @bandwidth_limits;
	push(@bandwidths, [ 0, _('Unlimited') ]);

	$form->select("TOR_RELAY_BANDWIDTH_RATE", _('Max. Rate:'), options => \@bandwidths);
	$form->number("TOR_RELAY_ACCOUNTING_LIMIT", _('Accounting Limit (MB):'), mark_required => 1);
	$form->select("TOR_RELAY_BANDWIDTH_BURST", _('Max. Burst:'), options => \@bandwidths);
	$form->select("TOR_RELAY_ACCOUNTING_PERIOD", _('Accounting Period:'),
		options => [ map { [ $_, $accounting_period_names{$_} ] } @accounting_periods ]);

	$form->row(undef, &Header::required() . " " . &Header::escape(_('Required Field')));

	$form->submit(_('Save'));

	print $form->fields();

	&Header::closebox();

	print $form->end();

	# If we have a control connection, show the stats.
	if ($torctrl) {
		&Header::openbox('100%', 'center', _('Statistics'));

		my @traffic = &TorTrafficStats($torctrl);

		if (@traffic) {
			my $table = UI::Table->new(
				columns => [
					{ row_header => 1 },
					{ html => 1 },
				],
				header => 0,
			);

			if ($settings{'TOR_RELAY_ENABLED'} eq 'on') {
				my $fingerprint = &TorRelayFingerprint($torctrl);

				if ($fingerprint) {
					$table->add_row([
						_('Relay Fingerprint:'),
						"<a href='https://metrics.torproject.org/rs.html#details/@{[ &Header::escape($fingerprint) ]}' target='_blank'>@{[ &Header::escape($fingerprint) ]}</a>",
					]);
				}
			}

			my $address = TorGetInfo($torctrl, "address");

			if ($address) {
				$table->add_row([ _('Relay External Address:'), &Header::escape($address) ]);
			}

			$table->add_row([
				_('Total Traffic (read/written):'),
				&Header::escape(&General::format_bytes($traffic[0]) . "/" . &General::format_bytes($traffic[1])),
			]);

			print $table->render();
		}

		my $accounting = &TorAccountingStats($torctrl);

		if ($accounting) {
			my $table = UI::Table->new(
				columns => [
					{ title => _('Accounting', 'Tor'), header_span => 2 },
					{},
				],
			);

			if ($accounting->{'hibernating'} eq "hard") {
				$table->add_row([
					{ text => _('Traffic limit has been reached.'), colspan => 2, class => "has-text-centered" },
				], class => "is-danger");

			} elsif ($accounting->{'hibernating'} eq "soft") {
				$table->add_row([
					{ text => _('Traffic limit almost reached. Not accepting any new connections.'), colspan => 2, class => "has-text-centered" },
				], highlight => 1);
			}

			$table->add_row([
				_('Interval (UTC)'),
				"$accounting->{'interval-start'} - $accounting->{'interval-end'}",
			]);

			$table->add_row([
				_('Traffic (read/written)'),
				&General::format_bytes($accounting->{'bytes_read'}) . "/" . &General::format_bytes($accounting->{'bytes_written'})
					. " (" . &General::format_bytes($accounting->{'bytes-left_read'}) . "/" . &General::format_bytes($accounting->{'bytes-left_written'})
					. " " . _('Left') . ")",
			]);

			print $table->render();
		}

		my @nodes = &TorORConnStatus($torctrl);

		if (@nodes) {
			my $nodes_length = scalar @nodes;

			my $table = UI::Table->new(
				columns => [
					{ title => _('Connected Relays'), html => 1 },
					{ title => "($nodes_length)", header_span => 2, html => 1 },
					{ align => "right" },
				],
			);

			foreach my $node (@nodes) {
				my $address = "";

				if (exists($node->{'country_code'})) {
					# Get the flag icon of the country.
					my $flag_icon = &Location::Functions::get_flag_icon($node->{'country_code'});

					# Check if a flag for the given country is available.
					if ($flag_icon) {
						$address .= "<a href='country.cgi#@{[ &Header::escape($node->{'country_code'}) ]}'>" . &Header::icon($flag_icon, title => $node->{'country_code'}) . "</a> ";
					} else {
						$address .= &Header::icon("/images/flags/blank.png") . " ";
					}
				}

				$address .= "<a href='ipinfo.cgi?ip=@{[ &Header::escape($node->{'address'}) ]}'>@{[ &Header::escape($node->{'address'}) ]}</a>:@{[ &Header::escape($node->{'port'}) ]}";

				$table->add_row([
					"<a href='https://metrics.torproject.org/rs.html#details/@{[ &Header::escape($node->{'fingerprint'}) ]}' target='_blank'>@{[ &Header::escape($node->{'name'}) ]}</a>",
					$address,
					"~$node->{'bandwidth_string'}",
				]);
			}

			print $table->render();
		}

		&Header::closebox();
	}

	&Header::closepage();
}

sub BuildConfiguration() {
	my %settings = ();
	&General::readhash("${General::swroot}/tor/settings", \%settings);

	my $torrc = "${General::swroot}/tor/torrc";

	my @torrc = ();

	# Global settings.
	push(@torrc, "Sandbox 1\n");
	push(@torrc, "HardwareAccel 1\n");
	push(@torrc, "ClientUseIPv6 0\n");
	push(@torrc, "ControlPort $TOR_CONTROL_PORT\n");

	if ($settings{'TOR_ENABLED'} eq 'on') {
		my $strict_nodes = 0;

		push(@torrc, "SocksPort 0.0.0.0:$settings{'TOR_SOCKS_PORT'}\n");

		my @subnets = split(",", $settings{'TOR_ALLOWED_SUBNETS'});
		foreach (@subnets) {
			push(@torrc, "SocksPolicy accept $_\n") if (&Network::check_subnet($_));
		}
		push(@torrc, "SocksPolicy reject *\n") if (@subnets);

		if ($settings{'TOR_GUARD_COUNTRY'} ne '') {
			$strict_nodes = 1;
			my $countrylist;

			for my $singlecountry (split(/\|/, $settings{'TOR_GUARD_COUNTRY'})) {
				if ($countrylist eq '') {
					$countrylist = "{" . lc $singlecountry . "}";
				} else {
					$countrylist = $countrylist . "," . "{" . lc $singlecountry . "}";
				}
			}

			push(@torrc, "EntryNodes $countrylist\n");
		}

		if ($settings{'TOR_USE_GUARD_NODES'} ne '') {
			$strict_nodes = 1;

			my @nodes = split(",", $settings{'TOR_USE_GUARD_NODES'});
			foreach (@nodes) {
				push(@torrc, "EntryNode $_\n");
			}
		}

		if ($settings{'TOR_EXIT_COUNTRY'} ne '') {
			$strict_nodes = 1;
			my $countrylist;

			for my $singlecountry (split(/\|/, $settings{'TOR_EXIT_COUNTRY'})) {
				if ($countrylist eq '') {
					$countrylist = "{" . lc $singlecountry . "}";
				} else {
					$countrylist = $countrylist . "," . "{" . lc $singlecountry . "}";
				}
			}

			push(@torrc, "ExitNodes $countrylist\n");
		}

		if ($settings{'TOR_USE_EXIT_NODES'} ne '') {
			$strict_nodes = 1;

			my @nodes = split(",", $settings{'TOR_USE_EXIT_NODES'});
			foreach (@nodes) {
				push(@torrc, "ExitNodes $_\n");
			}
		}

		if ($strict_nodes > 0) {
			push(@torrc, "StrictNodes 1\n");
		}
	 } else {
		push(@torrc, "SocksPort 0\n");
	 }

	if ($settings{'TOR_RELAY_ENABLED'} eq 'on') {
		# Reject access to private networks.
		push(@torrc, "ExitPolicyRejectPrivate 1\n");

		push(@torrc, "ORPort $settings{'TOR_RELAY_PORT'} IPv4Only\n");

		if ($settings{'TOR_RELAY_DIRPORT'} ne '0') {
			push(@torrc, "DirPort $settings{'TOR_RELAY_DIRPORT'} IPv4Only\n");
		}

		if ($settings{'TOR_RELAY_ADDRESS'} ne '') {
			push(@torrc, "Address $settings{'TOR_RELAY_ADDRESS'}\n");
		}

		if ($settings{'TOR_RELAY_NICKNAME'} ne '') {
			push(@torrc, "Nickname $settings{'TOR_RELAY_NICKNAME'}\n");
		}

		if ($settings{'TOR_RELAY_CONTACT_INFO'} ne '') {
			push(@torrc, "ContactInfo $settings{'TOR_RELAY_CONTACT_INFO'}\n");
		}

		# Limit to bridge mode.
		my $is_bridge = 0;

		if ($settings{'TOR_RELAY_MODE'} eq 'bridge') {
			$is_bridge++;

		# Private bridge.
		} elsif ($settings{'TOR_RELAY_MODE'} eq 'private-bridge') {
			$is_bridge++;

			push(@torrc, "PublishServerDescriptor 0\n");

		# Exit node.
		} elsif ($settings{'TOR_RELAY_MODE'} eq 'exit') {
			push(@torrc, "ExitPolicy accept *:*\n");

		# Relay only.
		} elsif ($settings{'TOR_RELAY_MODE'} eq 'relay') {
			push(@torrc, "ExitPolicy reject *:*\n");
		}

		if ($is_bridge > 0) {
			push(@torrc, "BridgeRelay 1\n");
			push(@torrc, "Exitpolicy reject *:*\n");
		}

		if ($settings{'TOR_RELAY_BANDWIDTH_RATE'} > 0) {
			push(@torrc, "RelayBandwidthRate " . ($settings{'TOR_RELAY_BANDWIDTH_RATE'} / 8) . " KB\n");

			if ($settings{'TOR_RELAY_BANDWIDTH_BURST'} > 0) {
				push(@torrc, "RelayBandwidthBurst " . ($settings{'TOR_RELAY_BANDWIDTH_BURST'} / 8) . " KB\n");
			}
		}

		if ($settings{'TOR_RELAY_ACCOUNTING_LIMIT'} > 0) {
			push(@torrc, "AccountingMax ".$settings{'TOR_RELAY_ACCOUNTING_LIMIT'}." MB\n");

			if ($settings{'TOR_RELAY_ACCOUNTING_PERIOD'} eq 'daily') {
				push(@torrc, "AccountingStart day 00:00\n");
			} elsif ($settings{'TOR_RELAY_ACCOUNTING_PERIOD'} eq 'weekly') {
				push(@torrc, "AccountingStart week 1 00:00\n");
			} elsif ($settings{'TOR_RELAY_ACCOUNTING_PERIOD'} eq 'monthly') {
				push(@torrc, "AccountingStart month 1 00:00\n");
			}
		}
	}

	&General::write_file($torrc, @torrc);

	# Restart the service.
	if (($settings{'TOR_ENABLED'} eq 'on') || ($settings{'TOR_RELAY_ENABLED'} eq 'on')) {
		&General::system("/usr/local/bin/torctrl", "restart");
	} else {
		&General::system("/usr/local/bin/torctrl", "stop");
	}
}

sub TorConnect() {
	my $socket = new IO::Socket::INET(
		Proto => 'tcp', PeerAddr => '127.0.0.1', PeerPort => $TOR_CONTROL_PORT,
	) or return;

	$socket->autoflush(1);

	# Authenticate.
	&TorSendCommand($socket, "AUTHENTICATE");

	return $socket;
}

sub TorSendCommand() {
	my ($socket, $cmd) = @_;

	# Replace line ending with \r\n.
	chomp $cmd;
	$cmd .= "\r\n";

	$socket->send($cmd);

	my @output = ();
	while (my $line = <$socket>) {
		# Skip empty lines.
		if ($line =~ /^.\r\n$/) {
			next;
		}

		# Command has been successfully executed.
		if ($line =~ /250 OK/) {
			last;

		# Error.
		} elsif ($line =~ /^5\d+/) {
			last;

		} else {
			# Remove line endings.
			$line =~ s/\r\n$//;

			push(@output, $line);
		}
	}

	return @output;
}

sub TorSendCommandOneLine() {
	my ($tor, $cmd) = @_;

	my @output = &TorSendCommand($tor, $cmd);
	return $output[0];
}

sub TorGetInfo() {
	my ($tor, $cmd) = @_;

	my $output = &TorSendCommandOneLine($tor, "GETINFO ".$cmd);

	my ($key, $value) = split("=", $output);
	return $value;
}

sub TorClose() {
	my $socket = shift;

	if ($socket) {
		$socket->shutdown(2);
	}
}

sub TorTrafficStats() {
	my $tor = shift;

	my $output_read    = &TorGetInfo($tor, "traffic/read");
	my $output_written = &TorGetInfo($tor, "traffic/written");

	return ($output_read, $output_written);
}

sub TorRelayFingerprint() {
	my $tor = shift;

	return &TorGetInfo($tor, "fingerprint");
}

sub TorORConnStatus() {
	my $tor = shift;
	my @nodes = ();

	my @output = &TorSendCommand($tor, "GETINFO orconn-status");
	foreach (@output) {
		$_ =~ s/^250[\+-]orconn-status=//;
		next if ($_ eq "");
		last if ($_ eq ".");
		next unless ($_ =~ /^\$/);

		my @line = split(" ", $_);
		my @node = split(/[=~]/, $line[0]);

		my $node = &TorNodeDescription($tor, $node[0]);
		if ($node) {
			push(@nodes, $node);
		}
	}

	# Sort by names.
	@nodes = sort { $a->{'name'} cmp $b->{'name'} } @nodes;

	return @nodes;
}

sub TorNodeDescription() {
	my ($tor, $fingerprint) = @_;
	$fingerprint =~ s/\$//;

	my $node = {
		fingerprint  => $fingerprint,
		exit_node    => 0,
	};

	my @output = &TorSendCommand($tor, "GETINFO ns/id/$node->{'fingerprint'}");

	foreach (@output) {
		# Router
		if ($_ =~ /^r (\w+) (.*) (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) (\d+)/) {
			$node->{'name'}    = $1;
			$node->{'address'} = $3;
			$node->{'port'}    = $4;

			my $country_code = &Location::Functions::lookup_country_code($node->{'address'});
			$node->{'country_code'} = $country_code;

		# Flags
		} elsif ($_ =~ /^s (.*)$/) {
			$node->{'flags'} = split(" ", $1);

			foreach my $flag ($node->{'flags'}) {
				if ($flag eq "Exit") {
					$node->{'exit_node'}++;
				}
			}

		# Bandwidth
		} elsif ($_ =~ /^w Bandwidth=(\d+)/) {
			$node->{'bandwidth'} = $1 * 8;
			$node->{'bandwidth_string'} = &FormatBitsPerSecond($node->{'bandwidth'});
		}
	}

	if (exists($node->{'name'})) {
		return $node;
	}
}

sub TorAccountingStats() {
	my $tor = shift;
	my $ret = {};

	my $enabled = &TorGetInfo($tor, "accounting/enabled");
	if ($enabled ne '1') {
		return;
	}

	my @cmds = ("hibernating", "interval-start", "interval-end");
	foreach (@cmds) {
		$ret->{$_} = &TorGetInfo($tor, "accounting/$_");
	}

	my @cmds = ("bytes", "bytes-left");
	foreach (@cmds) {
		my $output = &TorGetInfo($tor, "accounting/$_");
		my @bytes = split(" ", $output);

		$ret->{$_."_read"}    = $bytes[0];
		$ret->{$_."_written"} = $bytes[1];
	}

	return $ret;
}

sub FormatBitsPerSecond() {
	my $bits = shift;

	my @units = ("bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s");
	my $units_index = 0;

	while (($units_index <= $#units) && ($bits >= 1024)) {
		$units_index++;
		$bits /= 1024;
	}

	return sprintf("%.2f %s", $bits, $units[$units_index]);
}
